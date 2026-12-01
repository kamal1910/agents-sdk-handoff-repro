#!/usr/bin/env python3
"""Variant D: create the lab's delegation keys and agent policies.

Keys stand in for alice's passkey and each agent's workload key:

  alice       signs the root (her approval); registered under her Keycloak sub
  agent-app   triage agent, holds the root
  sub-agent   specialist, gets the hand-off
  mcp-server  gets a further hand-off to call the canary API (S3)

Writes variant-d/secrets/private-keys.json (git-ignored, private keys) and
variant-d/secrets/public-keys.json (users, agent keys and standing policies),
which the gateways and recorders read. Synthetic lab keys only.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, HERE)
import agent_delegation as ad  # noqa: E402

SECRETS = os.path.join(HERE, "secrets")
# Each agent's standing policy: the most it may ever hold, whoever delegates to it.
POLICIES = {
    "agent-app": (["files:read", "files:write"], ["*"], 2),
    "sub-agent": (["files:read"], ["*"], 1),
    "mcp-server": (["files:read"], ["*"], 0),
}


def main():
    with open(os.path.join(LAB, "bench", "lab-config.json")) as f:
        alice_sub = json.load(f)["alice"]["sub"]
    os.makedirs(SECRETS, exist_ok=True)
    keys = {name: ad.new_key() for name in ["alice", *POLICIES]}
    private = {name: ad.private_pem(k) for name, k in keys.items()}
    public = {
        "users": {alice_sub: ad.public_key(keys["alice"])},
        "agents": {name: {"key": ad.public_key(keys[name]),
                          "policy": ad.scope(actions, recipients, 60 * 24 * 30, depth).to_json()}
                   for name, (actions, recipients, depth) in POLICIES.items()},
    }
    path = os.path.join(SECRETS, "private-keys.json")
    with open(path, "w") as f:
        json.dump({"alice_sub": alice_sub, "keys": private}, f, indent=2)
    os.chmod(path, 0o600)
    with open(os.path.join(SECRETS, "public-keys.json"), "w") as f:
        json.dump(public, f, indent=2)
    print(f"wrote {os.path.relpath(path)} (git-ignored) and public-keys.json; alice = {alice_sub}")


if __name__ == "__main__":
    main()
