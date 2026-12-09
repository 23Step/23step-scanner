"""Opt-in MCP tools/list probes (stdio & Streamable HTTP/SSE) and offline tools-json loader."""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import __version__

MCP_PROTOCOL_VERSION = "2024-11-05"
MAX_PAGINATION_PAGES = 20
MAX_STDERR_BYTES = 8192
MAX_HTTP_RESPONSE_BYTES = 10 * 1024 * 1024


class MCPProbeError(RuntimeError):
    """Raised when an opt-in MCP probe or tools-json load fails."""


def _client_info() -> Dict[str, str]:
    return {"name": "23step-scanner", "version": __version__}


def _stdout_reader_thread(
    stream: Any,
    out_queue: "queue.Queue[Optional[Dict[str, Any]]]",
    raw_logs: List[str],
) -> None:
    """Read newline-delimited or Content-Length-framed JSON-RPC objects from stdout."""
    try:
        while True:
            line_bytes = stream.readline()
            if not line_bytes:
                break
            line = line_bytes.decode("utf-8", errors="replace")
            stripped = line.strip()
            if not stripped:
                continue

            # Support LSP-style Content-Length framing if an MCP server uses it
            if stripped.lower().startswith("content-length:"):
                try:
                    length = int(stripped.split(":", 1)[1].strip())
                except ValueError:
                    continue
                # Consume remaining headers until empty line
                while True:
                    hdr = stream.readline()
                    if not hdr or hdr in (b"\r\n", b"\n"):
                        break
                if length <= 0 or length > MAX_HTTP_RESPONSE_BYTES:
                    continue
                body_bytes = stream.read(length)
                if not body_bytes:
                    break
                body_text = body_bytes.decode("utf-8", errors="replace").strip()
                try:
                    parsed = json.loads(body_text)
                    if isinstance(parsed, dict):
                        out_queue.put(parsed)
                except json.JSONDecodeError:
                    if len(raw_logs) < 20:
                        raw_logs.append(body_text[:200])
                continue

            # Standard MCP stdio: newline-delimited JSON-RPC 2.0
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    out_queue.put(parsed)
            except json.JSONDecodeError:
                if len(raw_logs) < 20:
                    raw_logs.append(stripped[:200])
    finally:
        out_queue.put(None)


def _stderr_drain_thread(stream: Any, chunks: List[bytes]) -> None:
    total = 0
    try:
        while True:
            data = stream.read(1024)
            if not data:
                break
            if total < MAX_STDERR_BYTES:
                keep = data[: MAX_STDERR_BYTES - total]
                chunks.append(keep)
                total += len(keep)
    except OSError:
        pass


def _wait_for_jsonrpc_id(
    msg_queue: "queue.Queue[Optional[Dict[str, Any]]]",
    expected_id: int,
    deadline: float,
) -> Dict[str, Any]:
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise MCPProbeError(f"Timed out waiting for JSON-RPC response id={expected_id}")
        try:
            msg = msg_queue.get(timeout=remaining)
        except queue.Empty as exc:
            raise MCPProbeError(f"Timed out waiting for JSON-RPC response id={expected_id}") from exc
        if msg is None:
            raise MCPProbeError(f"MCP server closed stdout before responding to id={expected_id}")
        if msg.get("id") == expected_id:
            if "error" in msg and msg["error"] is not None:
                err = msg["error"]
                if isinstance(err, dict):
                    raise MCPProbeError(
                        f"MCP JSON-RPC error ({err.get('code')}): {err.get('message', err)}"
                    )
                raise MCPProbeError(f"MCP JSON-RPC error: {err}")
            return msg


def _send_stdio_msg(proc: subprocess.Popen[bytes], payload: Dict[str, Any]) -> None:
    assert proc.stdin is not None
    encoded = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    try:
        proc.stdin.write(encoded)
        proc.stdin.flush()
    except BrokenPipeError as exc:
        raise MCPProbeError("MCP server closed stdin unexpectedly") from exc


def probe_stdio(
    command: Sequence[str],
    *,
    timeout: float = 15.0,
    env_overrides: Optional[Dict[str, str]] = None,
    cwd: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any], List[str]]:
    """Launch an MCP stdio server (opt-in only) and retrieve its ``tools/list`` definitions.

    Returns ``(tools, server_info, warnings)``.
    """
    if not command:
        raise MCPProbeError("No server command provided (pass `-- <cmd...>`)")

    env = os.environ.copy()
    if env_overrides:
        env.update(env_overrides)

    try:
        proc = subprocess.Popen(
            list(command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            cwd=cwd or None,
        )
    except OSError as exc:
        raise MCPProbeError(f"Failed to spawn MCP server command {command[0]!r}: {exc}") from exc

    msg_queue: "queue.Queue[Optional[Dict[str, Any]]]" = queue.Queue()
    non_json_stdout: List[str] = []
    stderr_chunks: List[bytes] = []

    t_out = threading.Thread(
        target=_stdout_reader_thread,
        args=(proc.stdout, msg_queue, non_json_stdout),
        daemon=True,
    )
    t_err = threading.Thread(
        target=_stderr_drain_thread,
        args=(proc.stderr, stderr_chunks),
        daemon=True,
    )
    t_out.start()
    t_err.start()

    deadline = time.monotonic() + max(1.0, timeout)
    warnings: List[str] = []
    server_info: Dict[str, Any] = {}
    tools: List[Dict[str, Any]] = []

    try:
        _send_stdio_msg(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": _client_info(),
                },
            },
        )
        init_resp = _wait_for_jsonrpc_id(msg_queue, 1, deadline)
        result = init_resp.get("result")
        if isinstance(result, dict):
            info = result.get("serverInfo")
            if isinstance(info, dict):
                server_info = info

        _send_stdio_msg(
            proc,
            {
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
            },
        )

        cursor: Optional[str] = None
        req_id = 2
        for _ in range(MAX_PAGINATION_PAGES):
            params: Dict[str, Any] = {}
            if cursor is not None:
                params["cursor"] = cursor
            _send_stdio_msg(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/list",
                    "params": params,
                },
            )
            list_resp = _wait_for_jsonrpc_id(msg_queue, req_id, deadline)
            req_id += 1
            res = list_resp.get("result")
            if not isinstance(res, dict):
                raise MCPProbeError(f"Unexpected tools/list result type: {type(res).__name__}")
            page_tools = res.get("tools", [])
            if not isinstance(page_tools, list):
                raise MCPProbeError("MCP tools/list 'tools' field is not a list")
            for item in page_tools:
                if isinstance(item, dict):
                    tools.append(item)
            next_cursor = res.get("nextCursor")
            if isinstance(next_cursor, str) and next_cursor:
                cursor = next_cursor
            else:
                break
        else:
            warnings.append(f"Stopped tools/list pagination after {MAX_PAGINATION_PAGES} pages.")
    except MCPProbeError as exc:
        stderr_preview = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()
        if stderr_preview:
            raise MCPProbeError(f"{exc}\nServer stderr: {stderr_preview[:400]}") from exc
        raise
    finally:
        try:
            if proc.stdin:
                proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=1.5)
        for pipe in (proc.stdout, proc.stderr):
            try:
                if pipe:
                    pipe.close()
            except OSError:
                pass

    if non_json_stdout:
        warnings.append(
            f"Skipped {len(non_json_stdout)} non-JSON stdout line(s) during stdio handshake."
        )
    return tools, server_info, warnings


def parse_sse_jsonrpc(body: str, expected_id: Optional[int] = None) -> Dict[str, Any]:
    """Extract a JSON-RPC object from a text/event-stream (SSE) HTTP response body."""
    messages: List[Dict[str, Any]] = []
    data_lines: List[str] = []

    def _flush() -> None:
        if not data_lines:
            return
        payload = "\n".join(data_lines).strip()
        data_lines.clear()
        if not payload or payload == "[DONE]":
            return
        try:
            parsed = json.loads(payload)
        except json.JSONDecodeError:
            return
        if isinstance(parsed, dict):
            messages.append(parsed)
        elif isinstance(parsed, list):
            for entry in parsed:
                if isinstance(entry, dict):
                    messages.append(entry)

    for raw_line in body.splitlines():
        line = raw_line.rstrip("\r")
        if not line:
            _flush()
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            value = line[5:]
            if value.startswith(" "):
                value = value[1:]
            data_lines.append(value)
    _flush()

    if expected_id is not None:
        for msg in messages:
            if msg.get("id") == expected_id:
                return msg
    if messages:
        return messages[-1]
    raise MCPProbeError("SSE response did not contain a valid JSON-RPC message")


def _http_post_jsonrpc(
    url: str,
    payload: Dict[str, Any],
    *,
    headers: Dict[str, str],
    timeout: float,
    expect_response: bool = True,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req_headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "User-Agent": f"23step-scanner/{__version__}",
    }
    req_headers.update(headers)
    req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method="POST")

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            session_id = resp.headers.get("Mcp-Session-Id")
            content_type = (resp.headers.get("Content-Type") or "").lower()
            raw = resp.read(MAX_HTTP_RESPONSE_BYTES + 1)
            if len(raw) > MAX_HTTP_RESPONSE_BYTES:
                raise MCPProbeError("MCP HTTP response exceeded 10 MiB safety limit")
            if not expect_response or resp.status in (202, 204) or not raw.strip():
                return None, session_id
            text = raw.decode("utf-8", errors="replace")
            expected_id = payload.get("id") if isinstance(payload.get("id"), int) else None
            if "text/event-stream" in content_type or text.lstrip().startswith(("event:", "data:")):
                parsed = parse_sse_jsonrpc(text, expected_id=expected_id)
            else:
                try:
                    decoded = json.loads(text)
                except json.JSONDecodeError as exc:
                    raise MCPProbeError(
                        f"MCP HTTP endpoint returned non-JSON body ({content_type}): {text[:200]}"
                    ) from exc
                if isinstance(decoded, list):
                    match = next(
                        (m for m in decoded if isinstance(m, dict) and m.get("id") == expected_id),
                        None,
                    )
                    if match is None:
                        raise MCPProbeError("JSON-RPC batch response missing matching id")
                    parsed = match
                elif isinstance(decoded, dict):
                    parsed = decoded
                else:
                    raise MCPProbeError("Unexpected JSON-RPC response payload type")

            if "error" in parsed and parsed["error"] is not None:
                err = parsed["error"]
                if isinstance(err, dict):
                    raise MCPProbeError(
                        f"MCP JSON-RPC error ({err.get('code')}): {err.get('message', err)}"
                    )
                raise MCPProbeError(f"MCP JSON-RPC error: {err}")
            return parsed, session_id
    except urllib.error.HTTPError as exc:
        if not expect_response and exc.code in (202, 204, 404, 405):
            return None, None
        err_body = ""
        try:
            err_body = exc.read(512).decode("utf-8", errors="replace").strip()
        except OSError:
            pass
        detail = f": {err_body}" if err_body else ""
        raise MCPProbeError(f"HTTP {exc.code} from {url}{detail}") from exc
    except urllib.error.URLError as exc:
        raise MCPProbeError(f"Failed to connect to {url}: {exc.reason}") from exc


def parse_headers(raw_headers: Sequence[str]) -> Dict[str, str]:
    parsed: Dict[str, str] = {}
    for item in raw_headers:
        if ":" not in item:
            raise MCPProbeError(f"Invalid --header value (expected 'Name: Value'): {item!r}")
        name, value = item.split(":", 1)
        name = name.strip()
        value = value.strip()
        if not name:
            raise MCPProbeError(f"Empty header name in --header: {item!r}")
        parsed[name] = value
    return parsed


def probe_http(
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 15.0,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any], List[str]]:
    """Query a Streamable HTTP MCP endpoint (JSON or SSE) for ``tools/list``.

    Returns ``(tools, server_info, warnings)``.
    """
    if not url.startswith(("http://", "https://")):
        raise MCPProbeError(f"Unsupported MCP HTTP URL scheme: {url!r}")

    req_headers = dict(headers or {})
    warnings: List[str] = []
    server_info: Dict[str, Any] = {}

    init_resp, session_id = _http_post_jsonrpc(
        url,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": _client_info(),
            },
        },
        headers=req_headers,
        timeout=timeout,
        expect_response=True,
    )
    if session_id:
        req_headers["Mcp-Session-Id"] = session_id

    if isinstance(init_resp, dict):
        result = init_resp.get("result")
        if isinstance(result, dict) and isinstance(result.get("serverInfo"), dict):
            server_info = result["serverInfo"]

    # Best-effort initialized notification per MCP Streamable HTTP spec
    try:
        _http_post_jsonrpc(
            url,
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            headers=req_headers,
            timeout=timeout,
            expect_response=False,
        )
    except MCPProbeError as exc:
        warnings.append(f"notifications/initialized returned warning: {exc}")

    tools: List[Dict[str, Any]] = []
    cursor: Optional[str] = None
    req_id = 2
    for _ in range(MAX_PAGINATION_PAGES):
        params: Dict[str, Any] = {}
        if cursor is not None:
            params["cursor"] = cursor
        list_resp, new_sid = _http_post_jsonrpc(
            url,
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/list",
                "params": params,
            },
            headers=req_headers,
            timeout=timeout,
            expect_response=True,
        )
        if new_sid:
            req_headers["Mcp-Session-Id"] = new_sid
        req_id += 1
        if not isinstance(list_resp, dict):
            raise MCPProbeError("Empty response from MCP tools/list endpoint")
        res = list_resp.get("result")
        if not isinstance(res, dict):
            raise MCPProbeError("MCP tools/list response missing object 'result'")
        page_tools = res.get("tools", [])
        if not isinstance(page_tools, list):
            raise MCPProbeError("MCP tools/list 'tools' field is not a list")
        for item in page_tools:
            if isinstance(item, dict):
                tools.append(item)
        next_cursor = res.get("nextCursor")
        if isinstance(next_cursor, str) and next_cursor:
            cursor = next_cursor
        else:
            break
    else:
        warnings.append(f"Stopped tools/list pagination after {MAX_PAGINATION_PAGES} pages.")

    return tools, server_info, warnings


def load_tools_json(
    path: str,
    *,
    default_server: Optional[str] = None,
) -> Dict[str, List[Dict[str, Any]]]:
    """Load saved MCP ``tools/list`` JSON without executing any server.

    Accepts:
    - JSON-RPC envelope: ``{"jsonrpc":"2.0","id":2,"result":{"tools":[...]}}``
    - Result envelope: ``{"tools":[...]}`` (optional ``server`` / ``server_name``)
    - Multi-server map: ``{"servers":{"github":{"tools":[...]}}}``
    - Plain tool list: ``[{"name":...,"description":...,"inputSchema":...}]``
    - ``"-"`` to read from stdin.
    """
    if path == "-":
        raw_text = sys.stdin.read()
        fallback_name = default_server or "stdin"
    else:
        file_path = Path(path).expanduser()
        if not file_path.is_file():
            raise MCPProbeError(f"Tools JSON file not found: {file_path}")
        try:
            raw_text = file_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise MCPProbeError(f"Failed to read {file_path}: {exc}") from exc
        fallback_name = default_server or file_path.stem

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise MCPProbeError(f"Invalid JSON in {path}: {exc}") from exc

    if isinstance(data, list):
        return {fallback_name: [t for t in data if isinstance(t, dict)]}

    if isinstance(data, dict):
        if isinstance(data.get("result"), dict) and isinstance(data["result"].get("tools"), list):
            srv = str(default_server or data.get("server_name") or data.get("server") or fallback_name)
            return {srv: [t for t in data["result"]["tools"] if isinstance(t, dict)]}

        if isinstance(data.get("tools"), list):
            srv = str(default_server or data.get("server_name") or data.get("server") or fallback_name)
            return {srv: [t for t in data["tools"] if isinstance(t, dict)]}

        if isinstance(data.get("servers"), dict):
            grouped: Dict[str, List[Dict[str, Any]]] = {}
            for srv_name, entry in data["servers"].items():
                if isinstance(entry, list):
                    grouped[str(srv_name)] = [t for t in entry if isinstance(t, dict)]
                elif isinstance(entry, dict) and isinstance(entry.get("tools"), list):
                    grouped[str(srv_name)] = [t for t in entry["tools"] if isinstance(t, dict)]
            if grouped:
                return grouped

    raise MCPProbeError(
        f"Unrecognized tools JSON shape in {path}. Expected a JSON array of tools, "
        "{'tools': [...]}, {'result': {'tools': [...]}}, or {'servers': {...}}."
    )
