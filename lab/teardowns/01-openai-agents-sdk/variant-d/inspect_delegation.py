"""Variant D: describe a delegation chain the way the recorders describe a JWT.

The bench scores recorder entries by `token_hash`, `claims` (sub, azp, act, aud,
scope, exp) and `signature`. For a request that carries an Intersection
Authority chain instead of a bearer token, this module verifies the chain from
public keys alone (no gateway, no database) and maps it onto those fields:

  sub        the user whose registered key signed the root (alice's Keycloak sub)
  act / azp  the chain's holders, oldest first; azp is the last holder, who signs
             the request proof
  aud        the last block's recipients (the hops it may be presented to)
  scope      the last block's actions
  exp        when the chain stops being valid (its earliest block expiry)
  signature  "valid" only when every block verifies back to the user's key

Never records the chain itself: only a 12-character hash, like the token recorder.
"""

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import agent_delegation as ad  # noqa: E402

PUBLIC = os.path.join(HERE, "secrets", "public-keys.json")
_KEYS = None


def _keys():
    global _KEYS
    if _KEYS is None:
        with open(PUBLIC) as f:
            data = json.load(f)
        _KEYS = {"users": data["users"],
                 "agents": {v["key"]: name for name, v in data["agents"].items()},
                 "policies": {v["key"]: ad.Scope.from_json(v["policy"]) for v in data["agents"].values()}}
    return _KEYS


def inspect_delegation(headers):
    """headers: a case-insensitive view or a dict with lower-case names."""
    get = lambda name: headers.get(name) or headers.get(name.lower())  # noqa: E731
    encoded, user = get("X-Delegation") or "", get("X-User") or ""
    rec = {"token_hash": hashlib.sha256(encoded.encode()).hexdigest()[:12], "format": "delegation-chain"}
    try:
        chain = ad.Chain.decode(encoded)
        keys = _keys()
        holders = [keys["agents"].get(b.holder_key, "unknown-key") for b in chain.blocks]
        last = chain.last.scope
        exp = min(b.scope.expires for b in chain.blocks)
    except Exception as exc:  # malformed input is logged, never fatal
        rec["format"], rec["signature"] = "malformed", f"invalid: {type(exc).__name__}"
        return rec
    user_key = keys["users"].get(user)
    ok, why = ad.verify_chain(chain, user_key, policies=keys["policies"]) if user_key else (False, "unknown user")
    act = None
    for holder in holders[:-1]:  # nested act: the outermost is the most recent earlier holder
        act = {"client_id": holder, "act": act} if act else {"client_id": holder}
    claims = {"sub": user, "azp": holders[-1], "aud": list(last.recipients),
              "scope": " ".join(last.actions), "exp": int(exp.timestamp())}
    if act:
        claims["act"] = act
    rec.update({"claims": claims, "actor_chain": holders[:-1][::-1], "blocks": len(chain.blocks),
                "root_id": chain.root_id[:12], "signature": "valid" if ok else f"invalid: {why}"})
    return rec
