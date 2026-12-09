#!/usr/bin/env python3
"""Sync step23_scanner/_fallback_rules.py from rules/*.json."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    rules_dir = root / "rules"
    packs = {
        p.name: json.loads(p.read_text(encoding="utf-8"))
        for p in sorted(rules_dir.glob("*.json"))
    }
    content = (
        '"""Auto-synced fallback copy of rules/*.json used when installed without data files.\n\n'
        "Regenerate with: python3 scripts/sync_fallback_rules.py\n"
        '"""\n\n'
        "from __future__ import annotations\n\n"
        "import json\n"
        "from typing import Any, Dict\n\n"
        f"_PACKS_JSON = {json.dumps(packs, separators=(',', ':'), ensure_ascii=True)!r}\n\n"
        "EMBEDDED_RULE_PACKS: Dict[str, Dict[str, Any]] = json.loads(_PACKS_JSON)\n"
    )
    out = root / "step23_scanner" / "_fallback_rules.py"
    out.write_text(content, encoding="utf-8")
    total = sum(len(v.get("rules", [])) for v in packs.values())
    sys.stdout.write(f"Synced {out} ({len(packs)} packs, {total} rules)\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
