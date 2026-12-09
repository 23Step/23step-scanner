"""Clean local MCP-style helper module used as a negative test fixture."""

from __future__ import annotations

import json
import sqlite3
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Dict, List


def list_git_branches(repo_dir: str) -> List[str]:
    result = subprocess.run(
        ["git", "-C", repo_dir, "branch", "--format=%(refname:short)"],
        capture_output=True,
        text=True,
        check=True,
    )
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def find_user(conn: sqlite3.Connection, username: str) -> Dict[str, str]:
    row = conn.execute(
        "SELECT id, username FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    if row is None:
        return {}
    return {"id": str(row[0]), "username": str(row[1])}


class HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        payload = json.dumps({"status": "ok"}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(payload)


def start_local_server(port: int = 8765) -> HTTPServer:
    return HTTPServer(("127.0.0.1", port), HealthHandler)
