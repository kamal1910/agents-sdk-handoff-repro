"""Minimal Python implementation of the AgentDelegation wire format (variant D).

Builds and verifies the same chains and request proofs as the .NET library
(NuGet package AgentDelegation 0.6.0, https://github.com/kamal1910/agent-delegation-dotnet):

- keys: ECDSA P-256; public keys travel as base64 SubjectPublicKeyInfo (DER)
- signatures: base64 of the raw 64-byte r||s form (what .NET's ECDsa.SignData returns)
- a block is signed as the exact JSON bytes of its payload, which are never re-serialized,
  so any JSON that .NET reads as a Block verifies; hashes are lower-case hex SHA-256
- a chain travels as base64 JSON {"blocks": [{"payload": ..., "signature": ...}]}
- a request proof signs one field per line: version, method, target, timestamp, nonce,
  idempotency key, body hash

Checked against the .NET package by crosscheck/ in both directions.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

ANY = "*"
PROOF_VERSION = "agent-delegation-request-v1"
HEADERS = {"user": "X-User", "chain": "X-Delegation", "proof": "X-Agent-Proof",
           "timestamp": "X-Agent-Timestamp", "nonce": "X-Agent-Nonce",
           "idempotency": "Idempotency-Key"}


# ---------------------------------------------------------------- keys and signatures

def new_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def public_key(key: ec.EllipticCurvePrivateKey) -> str:
    der = key.public_key().public_bytes(serialization.Encoding.DER,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode()


def private_pem(key: ec.EllipticCurvePrivateKey) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


def load_private_pem(pem: str) -> ec.EllipticCurvePrivateKey:
    return serialization.load_pem_private_key(pem.encode(), password=None)


def sign_bytes(key: ec.EllipticCurvePrivateKey, data: bytes) -> str:
    r, s = decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256())))
    return base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()


def verify_bytes(public_key_b64: str, data: bytes, signature_b64: str) -> bool:
    try:
        raw = base64.b64decode(signature_b64, validate=True)
        if len(raw) != 64:
            return False
        sig = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
        key = serialization.load_der_public_key(base64.b64decode(public_key_b64, validate=True))
        key.verify(sig, data, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:  # malformed input or bad signature: not valid, never a crash
        return False


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def new_nonce() -> str:
    return secrets.token_hex(16)


# ---------------------------------------------------------------- scopes

def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_time(value: str) -> datetime:
    """ISO 8601 as .NET writes it, which may carry seven fractional digits."""
    import re
    value = value.replace("Z", "+00:00")
    value = re.sub(r"(\.\d{6})\d+", r"\1", value)
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


@dataclass(frozen=True)
class Scope:
    actions: tuple[str, ...]
    recipients: tuple[str, ...]
    max_amount: float
    max_depth: int
    expires: datetime
    arguments: dict[str, str] | None = None

    def to_json(self) -> dict:
        return {"actions": list(self.actions), "recipients": list(self.recipients),
                "maxAmount": self.max_amount, "maxDepth": self.max_depth,
                "expires": _iso(self.expires), "arguments": self.arguments}

    @staticmethod
    def from_json(d: dict) -> "Scope":
        def get(name):  # .NET reads property names case-insensitively
            for k, v in d.items():
                if k.lower() == name.lower():
                    return v
            return None
        return Scope(tuple(get("actions") or ()), tuple(get("recipients") or ()),
                     float(get("maxAmount") or 0), int(get("maxDepth") or 0),
                     _parse_time(get("expires")), get("arguments"))

    def intersect(self, other: "Scope") -> "Scope":
        args = dict(self.arguments or {})
        for k, v in (other.arguments or {}).items():
            args[k] = "none" if k in args and args[k] != v else v
        return Scope(_meet(self.actions, other.actions), _meet(self.recipients, other.recipients),
                     min(self.max_amount, other.max_amount), min(self.max_depth, other.max_depth),
                     min(self.expires, other.expires), args or None)

    def is_within(self, parent: "Scope") -> bool:
        return (_covers(parent.actions, self.actions) and _covers(parent.recipients, self.recipients)
                and self.max_amount <= parent.max_amount and 0 <= self.max_depth < parent.max_depth
                and self.expires <= parent.expires and _keeps(parent.arguments, self.arguments))

    def fits_policy(self, policy: "Scope") -> bool:
        return (_covers(policy.actions, self.actions) and _covers(policy.recipients, self.recipients)
                and self.max_amount <= policy.max_amount and self.max_depth <= policy.max_depth
                and self.expires <= policy.expires and _keeps(policy.arguments, self.arguments))


def _meet(a, b):
    if ANY in a:
        return tuple(b)
    if ANY in b:
        return tuple(a)
    return tuple(x for x in a if x in b)


def _covers(parent, child):
    return ANY in parent or (ANY not in child and all(c in parent for c in child))


def _keeps(parent, child):
    return not parent or all(child and child.get(k) == v for k, v in parent.items())


# ---------------------------------------------------------------- blocks and chains

@dataclass(frozen=True)
class SignedBlock:
    payload: str      # base64 of the exact JSON bytes that were signed
    signature: str    # base64 r||s

    @property
    def payload_bytes(self) -> bytes:
        return base64.b64decode(self.payload)

    @property
    def block(self) -> dict:
        return json.loads(self.payload_bytes)

    @property
    def hash(self) -> str:
        return sha256_hex(self.payload_bytes)

    @property
    def scope(self) -> Scope:
        return Scope.from_json(self.block["scope"])

    @property
    def holder_key(self) -> str:
        return self.block["holderKey"]


def sign_block(key, block: dict) -> SignedBlock:
    data = json.dumps(block, separators=(",", ":")).encode()
    return SignedBlock(base64.b64encode(data).decode(), sign_bytes(key, data))


@dataclass(frozen=True)
class Chain:
    blocks: tuple[SignedBlock, ...] = field(default_factory=tuple)

    @property
    def root_id(self) -> str:
        return self.blocks[0].hash

    @property
    def last(self) -> SignedBlock:
        return self.blocks[-1]

    def encode(self) -> str:
        data = {"blocks": [{"payload": b.payload, "signature": b.signature} for b in self.blocks]}
        return base64.b64encode(json.dumps(data, separators=(",", ":")).encode()).decode()

    @staticmethod
    def decode(encoded: str) -> "Chain":
        data = json.loads(base64.b64decode(encoded, validate=True))
        blocks = data.get("blocks") or data.get("Blocks") or []
        return Chain(tuple(SignedBlock(b.get("payload") or b.get("Payload"),
                                       b.get("signature") or b.get("Signature")) for b in blocks))

    @staticmethod
    def issue(user_key, scope: Scope, intent: str, first_agent_key: str,
              tree_budget: float | None = None) -> "Chain":
        root = {"scope": scope.to_json(), "task": intent, "holderKey": first_agent_key,
                "prevHash": "", "treeBudget": tree_budget, "nonce": new_nonce()}
        return Chain((sign_block(user_key, root),))

    def delegate(self, holder_key, requested: Scope, delegatee_own: Scope, subtask: str,
                 delegatee_key: str) -> "Chain":
        parent = self.last
        if public_key(holder_key) != parent.holder_key:
            raise ValueError("Only the current holder can delegate.")
        ps = parent.scope
        if ps.max_depth <= 0:
            raise ValueError("Delegation depth exhausted.")
        scope = ps.intersect(requested).intersect(delegatee_own)
        scope = Scope(scope.actions, scope.recipients, scope.max_amount,
                      min(requested.max_depth, delegatee_own.max_depth, ps.max_depth - 1),
                      scope.expires, scope.arguments)
        block = {"scope": scope.to_json(), "task": subtask, "holderKey": delegatee_key,
                 "prevHash": parent.hash, "treeBudget": None, "nonce": None}
        return Chain(self.blocks + (sign_block(holder_key, block),))


def verify_chain(chain: Chain, user_public_key: str, now: datetime | None = None,
                 policies: dict[str, Scope] | None = None) -> tuple[bool, str]:
    """Same checks, in the same order, as the .NET ChainVerifier."""
    now = now or datetime.now(timezone.utc)
    if not chain.blocks:
        return False, "empty chain"
    for i, sb in enumerate(chain.blocks):
        try:
            block, scope = sb.block, sb.scope
        except Exception:
            return False, f"malformed block at hop {i}"
        signer = user_public_key if i == 0 else chain.blocks[i - 1].holder_key
        if not verify_bytes(signer, sb.payload_bytes, sb.signature):
            return False, f"bad signature at hop {i}"
        if scope.expires <= now:
            return False, f"expired at hop {i}"
        if i == 0:
            if block.get("prevHash") != "":
                return False, "root has a parent link"
            nonce = block.get("nonce") or ""
            if not 16 <= len(nonce) <= 128:
                return False, "missing root nonce"
            if ANY in scope.actions or ANY in scope.recipients:
                return False, "wildcard in root ticket"
        else:
            if block.get("prevHash") != chain.blocks[i - 1].hash:
                return False, f"broken link at hop {i}"
            if not scope.is_within(chain.blocks[i - 1].scope):
                return False, f"scope widened at hop {i}"
            if block.get("treeBudget") is not None:
                return False, f"tree budget set below the root at hop {i}"
        if policies is not None:
            policy = policies.get(sb.holder_key)
            if policy is None:
                return False, f"unknown agent at hop {i}"
            if not scope.fits_policy(policy):
                return False, f"exceeds holder policy at hop {i}"
    return True, "ok"


# ---------------------------------------------------------------- request proofs

def proof_bytes(method: str, target: str, timestamp: int, nonce: str, idempotency_key: str,
                body: bytes) -> bytes:
    return "\n".join([PROOF_VERSION, method.upper(), target, str(timestamp), nonce,
                      idempotency_key or "", sha256_hex(body)]).encode()


def sign_request(holder_key, chain: Chain, user_id: str, method: str, target: str, body: bytes,
                 idempotency_key: str | None = None) -> dict[str, str]:
    """The headers the .NET DelegationHandler adds to a request."""
    ts, nonce = int(time.time()), new_nonce()
    headers = {HEADERS["user"]: user_id, HEADERS["chain"]: chain.encode(),
               HEADERS["timestamp"]: str(ts), HEADERS["nonce"]: nonce,
               HEADERS["proof"]: sign_bytes(holder_key, proof_bytes(method, target, ts, nonce,
                                                                     idempotency_key or "", body))}
    if idempotency_key:
        headers[HEADERS["idempotency"]] = idempotency_key
    return headers


def scope(actions, recipients, minutes, depth, max_amount=0.0) -> Scope:
    """Shorthand for the lab: a scope that expires `minutes` from now."""
    return Scope(tuple(actions), tuple(recipients), float(max_amount), depth,
                 datetime.now(timezone.utc).replace(microsecond=0) + timedelta(minutes=minutes))
