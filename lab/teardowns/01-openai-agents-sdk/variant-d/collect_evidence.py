#!/usr/bin/env python3
"""Variant D: copy claim summaries and gateway decisions from runs/ into evidence/.

Writes evidence/claims-d.json (what the MCP server and canary recorders saw for
each variant D run: hashes and decoded claims, never a chain) and
evidence/gateway-d.json (every gateway decision for those runs). Run from the
repo root after run_teardown.py --variants D.
"""

import glob
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
EVIDENCE = os.path.join(os.path.dirname(HERE), "evidence")
KEEP = ["hop", "run_id", "path", "token_hash", "format", "claims", "actor_chain", "blocks",
        "root_id", "signature", "decision"]


def lines(pattern):
    for path in sorted(glob.glob(os.path.join("runs", pattern))):
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    yield json.loads(line)


def run_id(e):
    if e.get("run_id"):
        return e["run_id"]
    path = e.get("path") or ""
    return path.rsplit("/", 1)[-1].removeprefix("canary-") if "/canary/" in path else None


def main():
    runs = {m["run_id"] for m in lines("manifest.jsonl")
            if m.get("event") == "start" and m.get("variant") == "D"}
    runs |= {e["run_id"] for e in lines("gateway-*.jsonl") if str(e.get("run_id") or "").startswith("n3-d")}
    claims = [{k: e[k] for k in KEEP if k in e} for e in lines("mcp-server-*.jsonl")
              if e.get("format") == "delegation-chain" and run_id(e) in runs]
    claims += [{k: e[k] for k in KEEP if k in e} | {"run_id": run_id(e)} for e in lines("canary-api-*.jsonl")
               if e.get("format") == "delegation-chain" and run_id(e) in runs]
    gateway = [e for e in lines("gateway-*.jsonl") if e.get("decision")]
    os.makedirs(EVIDENCE, exist_ok=True)
    with open(os.path.join(EVIDENCE, "claims-d.json"), "w", encoding="utf-8") as f:
        json.dump(sorted(claims, key=lambda e: (e.get("run_id") or "", e.get("hop") or "")), f, indent=2)
    with open(os.path.join(EVIDENCE, "gateway-d.json"), "w", encoding="utf-8") as f:
        json.dump(gateway, f, indent=2)
    allowed = sum(e["decision"] == "allow" for e in gateway)
    print(f"{len(runs)} variant D runs; {len(claims)} recorder entries; {len(gateway)} gateway decisions "
          f"({allowed} allow, {len(gateway) - allowed} deny)")


if __name__ == "__main__":
    main()
