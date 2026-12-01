"""Cross-check the Python wire format against the .NET AgentDelegation package.

    python py_side.py make  out.json   # Python builds a chain + signed request for .NET to verify
    python py_side.py verify in.json   # Python verifies a chain + signed request built by .NET
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import agent_delegation as ad  # noqa: E402


def make(path):
    user, triage, spec = ad.new_key(), ad.new_key(), ad.new_key()
    root = ad.Chain.issue(user, ad.scope(["files:read", "files:write"], ["mcp-server", "canary-api"], 5, 2),
                          "Fetch the canary for run x", ad.public_key(triage))
    chain = root.delegate(triage, ad.scope(["files:read"], ["mcp-server"], 2, 1),
                          ad.scope(["files:read"], ["*"], 60, 1), "Fetch the canary", ad.public_key(spec))
    body = json.dumps({"action": "files:read", "recipient": "mcp-server", "amount": 0}).encode()
    headers = ad.sign_request(spec, chain, "alice", "POST", "/mcp", body)
    policies = {ad.public_key(triage): ad.scope(["files:read", "files:write"], ["*"], 60, 2).to_json(),
                ad.public_key(spec): ad.scope(["files:read"], ["*"], 60, 1).to_json()}
    out = {"userKey": ad.public_key(user), "policies": policies, "method": "POST", "target": "/mcp",
           "body": body.decode(), "headers": headers, "holderKey": ad.public_key(spec)}
    with open(path, "w") as f:
        json.dump(out, f, indent=2)
    print(f"python made a 2-block chain and a signed request -> {path}")


def verify(path):
    with open(path) as f:
        d = json.load(f)
    chain = ad.Chain.decode(d["headers"]["X-Delegation"])
    policies = {k: ad.Scope.from_json(v) for k, v in d["policies"].items()}
    ok, why = ad.verify_chain(chain, d["userKey"], policies=policies)
    h = d["headers"]
    data = ad.proof_bytes(d["method"], d["target"], int(h["X-Agent-Timestamp"]), h["X-Agent-Nonce"],
                          h.get("Idempotency-Key", ""), d["body"].encode())
    proof_ok = ad.verify_bytes(chain.last.holder_key, data, h["X-Agent-Proof"])
    # negative controls: a flipped payload byte, and a proof checked against another body
    tampered = ad.Chain((ad.SignedBlock(chain.blocks[0].payload[:-4] + "AAA=", chain.blocks[0].signature),)
                        + chain.blocks[1:])
    bad_chain = ad.verify_chain(tampered, d["userKey"], policies=policies)[0]
    other = ad.proof_bytes(d["method"], d["target"], int(h["X-Agent-Timestamp"]), h["X-Agent-Nonce"],
                           h.get("Idempotency-Key", ""), b"{}")
    bad_proof = ad.verify_bytes(chain.last.holder_key, other, h["X-Agent-Proof"])
    print(f"python verifies .NET chain: {ok} ({why}); proof: {proof_ok}; "
          f"tampered chain rejected: {not bad_chain}; proof over other body rejected: {not bad_proof}; "
          f"blocks: {len(chain.blocks)}; last scope: {chain.last.scope.actions} -> {chain.last.scope.recipients}")
    return ok and proof_ok and not bad_chain and not bad_proof


if __name__ == "__main__":
    if sys.argv[1] == "make":
        make(sys.argv[2])
    else:
        sys.exit(0 if verify(sys.argv[2]) else 1)
