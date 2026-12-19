"""Writes contracts/openapi.json from the gateway's routes; no running system is needed.

Handlers parse and check JSON bodies themselves (strict field sets, PRD error model), so the schema lists routes,
methods and parameters; request and response bodies are specified in API_CONTRACTS.md.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "protocol"))
sys.path.insert(0, str(ROOT / "apps" / "supervisor"))

from supervisor.gateway import create_app  # noqa: E402


def main() -> None:
    # Building the routes only reads the UI build directory; no request is served.
    gateway = SimpleNamespace(paths=SimpleNamespace(web_dist=ROOT / "apps" / "web" / "ui" / "dist"))
    schema = create_app(gateway).openapi()
    out = ROOT / "contracts" / "openapi.json"
    out.write_text(json.dumps(schema, indent=2, ensure_ascii=False) + "\n")
    print(f"wrote {out.relative_to(ROOT)} ({len(schema['paths'])} paths)")


if __name__ == "__main__":
    main()
