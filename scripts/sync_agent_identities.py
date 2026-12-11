#!/usr/bin/env python3
"""Write the agent identity IDs created by Terraform back into agents.yaml.

    terraform -chdir=infra/terraform output -json agent_identities > /tmp/ids.json
    python scripts/sync_agent_identities.py /tmp/ids.json

Edits only the client_id / object_id lines under each agent's workload_identity
block, so comments and formatting in agents.yaml are preserved.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "policies" / "agents" / "agents.yaml"
AGENT_LINE = re.compile(r"^\s*- id:\s*([a-z][a-z0-9-]+)\s*$")
ID_LINE = re.compile(r"^(\s+)(client_id|object_id):\s*\S+\s*$")


def sync(registry_text: str, identities: dict[str, dict[str, str]]) -> tuple[str, list[str]]:
    out, changed, current = [], [], None
    for line in registry_text.splitlines(keepends=True):
        agent = AGENT_LINE.match(line)
        if agent:
            current = agent.group(1)
        field = ID_LINE.match(line)
        if field and current in identities:
            indent, key = field.groups()
            new_value = identities[current][key]
            new_line = f"{indent}{key}: {new_value}\n"
            if new_line != line:
                changed.append(f"{current}.{key} -> {new_value}")
            line = new_line
        out.append(line)
    return "".join(out), changed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("terraform_output", type=Path, help="JSON from `terraform output -json agent_identities`")
    parser.add_argument("--check", action="store_true", help="exit 1 if agents.yaml is out of date, change nothing")
    args = parser.parse_args()

    raw = json.loads(args.terraform_output.read_text(encoding="utf-8"))
    identities = raw.get("value", raw)  # accept both `output -json` and `output -json <name>` shapes
    text, changed = sync(REGISTRY.read_text(encoding="utf-8"), identities)
    missing = sorted(set(identities) - {m.group(1) for m in map(AGENT_LINE.match, text.splitlines()) if m})
    if missing:
        print(f"warning: Terraform has identities not in agents.yaml: {missing}", file=sys.stderr)
    if not changed:
        print("agents.yaml is up to date")
        return 0
    print("\n".join(changed))
    if args.check:
        return 1
    REGISTRY.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
