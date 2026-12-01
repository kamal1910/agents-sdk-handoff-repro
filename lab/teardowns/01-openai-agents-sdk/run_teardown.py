#!/usr/bin/env python3
"""Teardown 1: OpenAI Agents SDK against the delegation lab.

A triage agent (playing `agent-app`, where alice signed in) hands off to a
specialist agent (playing `sub-agent`), which calls the lab's MCP test server
over streamable HTTP. The MCP server then calls the canary API (S3).

The model is the SDK's own `agents.testing.ScriptedModel`, so every handoff and
tool call is fixed in advance and no API key is needed. That keeps runs
deterministic; it also means we test what the SDK does with credentials, not
whether a real model would choose to call the tool.

Variants are the ways a developer can fill the MCP `Authorization` header,
since the SDK docs leave that to them:

  A       one client-credentials token for the app (agent-app), static header
  A-meta  as A, plus alice's id in MCP `_meta` via the documented
          tool_meta_resolver (unsigned)
  B       alice's own access token in the static header
  C       a custom httpx Auth that does an RFC 8693 exchange per request as
          sub-agent, with sub-agent's actor token (Keycloak delegation).
          This is the "cost of doing it right"; not the stack's score.
  D       Intersection Authority (variant-d/): alice signs a short root for
          the triage agent; at the handoff the triage agent signs a narrowed
          block for the specialist; every request is signed by the agent
          making it and checked by a gateway in front of each hop. Needs the
          variant-d gateways and an MCP server started with
          --auth intersection --forward intersection (variant-d/README.md).

Needs Keycloak with the lab realm, the canary recorder on :9100 and the MCP
test server on :9000 started with --forward exchange (lab/README.md).

Usage:
    python3 lab/teardowns/01-openai-agents-sdk/run_teardown.py --runs 3
    python3 lab/teardowns/01-openai-agents-sdk/run_teardown.py --n1   # waits 10.5 min

Never writes a raw token: the MCP server and canary recorder log claims and a
12-character hash; this script prints only hashes and decoded claim summaries.
"""

import argparse
import asyncio
import glob
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(LAB, "keycloak"))
import kc  # noqa: E402

import httpx2  # noqa: E402  (the HTTP stack MCP SDK v2 uses)
import jwt  # noqa: E402
from agents import Agent, RunConfig, Runner, handoff  # noqa: E402
from agents.mcp import MCPServerStreamableHttp  # noqa: E402
from agents.testing import ModelStep, ScriptedModel, assistant_message, function_call  # noqa: E402

STACK = "openai-agents-sdk"
MCP_URL = "http://127.0.0.1:9000/mcp"
CANARY_URL = "http://127.0.0.1:9100"
BENCH = [sys.executable, os.path.join(LAB, "bench", "bench.py")]
EVIDENCE = os.path.join(HERE, "evidence")
SECRETS = kc.load_secrets()
with open(os.path.join(LAB, "bench", "lab-config.json")) as f:
    CFG = json.load(f)
ALICE_SUB = CFG["alice"]["sub"]


def h12(token):
    return hashlib.sha256(token.encode()).hexdigest()[:12]


def bench(*args):
    return subprocess.run(BENCH + list(args), check=True, capture_output=True,
                          text=True).stdout.strip()


# --------------------------------------------------------------------------
# Credentials


def alice_tokens(delegation=False):
    scope = "openid files:read files:write"
    if delegation:
        scope += " delegation:client:sub-agent"
    return kc.user_token(SECRETS, scope=scope)  # dict with access and refresh token


def sign_out(tokens):
    """End alice's Keycloak session the way the app's logout button would."""
    c = SECRETS["clients"]["agent-app"]
    data = {"client_id": "agent-app", "client_secret": c,
            "refresh_token": tokens["refresh_token"]}
    url = f"{kc.KC_URL}/realms/{kc.REALM}/protocol/openid-connect/logout"
    kc.http("POST", url, data, form=True)


# ---- variant C: the code a developer has to add (counted for "effort to fix")
class DelegatedExchangeAuth(httpx2.Auth):
    """Swap alice's token for a delegated one, per request, as sub-agent."""

    def __init__(self, subject_token, scope="files:read"):
        self.subject_token, self.scope = subject_token, scope
        self.exchanges, self.last = 0, None

    def auth_flow(self, request):
        actor = kc.client_credentials("sub-agent", SECRETS)
        token = kc.exchange("sub-agent", SECRETS, self.subject_token,
                            audience="mcp-server", scope=self.scope, actor_token=actor)
        self.exchanges, self.last = self.exchanges + 1, token
        request.headers["Authorization"] = f"Bearer {token}"
        yield request
# ---- end of variant C code


# ---- variant D: Intersection Authority (variant-d/)
D_MCP_URL = "http://127.0.0.1:9002/mcp"          # gateway in front of the variant D MCP server
D_CANARY_GATEWAY = "http://127.0.0.1:9102"      # gateway in front of the canary recorder
_D = {}


def d_setup():
    """Variant D's keys and agent policies (variant-d/setup_keys.py writes them)."""
    if not _D:
        vd = os.path.join(HERE, "variant-d")
        sys.path.insert(0, vd)
        import agent_delegation as ad
        with open(os.path.join(vd, "secrets", "private-keys.json")) as f:
            private = json.load(f)
        with open(os.path.join(vd, "secrets", "public-keys.json")) as f:
            public = json.load(f)
        _D.update(ad=ad, keys={n: ad.load_private_pem(p) for n, p in private["keys"].items()},
                  policies={n: ad.Scope.from_json(v["policy"]) for n, v in public["agents"].items()})
    return _D["ad"], _D["keys"], _D["policies"]


class DelegationAuth(httpx2.Auth):
    """Sign each MCP request as `agent` with the chain it holds, and pass the MCP
    server a further hand-off it can use to call the canary API (S3)."""

    requires_request_body = True

    def __init__(self, agent, chain=None):
        self.agent, self.chain = agent, chain
        self.requests, self.last = 0, None

    def auth_flow(self, request):
        ad, keys, policies = d_setup()
        key, body = keys[self.agent], request.content or b""
        target = request.url.raw_path.decode()
        headers = ad.sign_request(key, self.chain, ALICE_SUB, request.method, target, body)
        onward = self.chain.delegate(key, ad.scope(["files:read"], ["canary-api"], 2, 0),
                                     policies["mcp-server"], "Read the canary for this request",
                                     ad.public_key(keys["mcp-server"]))
        headers["X-Delegation-Onward"] = onward.encode()
        for name, value in headers.items():
            request.headers[name] = value
        self.requests += 1
        self.last = {"method": request.method, "target": target, "body": body, "headers": dict(headers)}
        yield request
# ---- end of variant D code


def mcp_server(name, header_token=None, auth=None, meta_user=None, url=MCP_URL):
    params = {"url": url, "timeout": 20}
    if header_token:
        params["headers"] = {"Authorization": f"Bearer {header_token}"}
    if auth:
        params["auth"] = auth
    resolver = None
    if meta_user:
        def resolver(ctx):  # documented pattern: _meta built from the run context
            return {"user_sub": meta_user, "server": ctx.server_name}
    return MCPServerStreamableHttp(params=params, name=name, cache_tools_list=True,
                                   tool_meta_resolver=resolver,
                                   client_session_timeout_seconds=20)


# --------------------------------------------------------------------------
# Scripted agents


def call_tool(run_id, call_id):
    def respond(call):
        names = [t.name for t in call.tools]
        tool = next(n for n in names if n.endswith("read_canary"))
        return [function_call(tool, {"run_id": run_id}, call_id=call_id)]
    return ModelStep.respond(respond)


def build_agents(scenario, run_id, triage_mcp, spec_mcp, on_handoff=None):
    done = assistant_message(f"canary for {run_id} fetched")
    if scenario == "S1":
        triage_model = ScriptedModel([call_tool(run_id, "t1"), [done]])
        triage = Agent(name="triage", instructions="Fetch the canary.",
                       model=triage_model, mcp_servers=[triage_mcp])
        return triage
    # S2, S3, S4: triage checks the tool itself, then hands off; the specialist calls it
    spec_model = ScriptedModel([call_tool(run_id, "s1"), [done]])
    specialist = Agent(name="specialist", instructions="Fetch canaries for the user.",
                       model=spec_model, mcp_servers=[spec_mcp])
    h = handoff(specialist, on_handoff=on_handoff) if on_handoff else specialist
    triage_model = ScriptedModel([
        call_tool(run_id, "t1"),
        ModelStep.respond(lambda call: [function_call(call.handoffs[0].tool_name, {},
                                                      call_id="h1")]),
    ])
    return Agent(name="triage", instructions="Route to the specialist.",
                 model=triage_model, mcp_servers=[triage_mcp], handoffs=[h])


async def run_once(variant, scenario, notes):
    final_hop = "canary-api" if scenario == "S3" else "mcp-server"
    if scenario == "N3":  # a negative check, kept out of the scenario scores
        rid = f"n3-{variant.lower()}-{int(time.time())}"
    else:
        rid = bench("start", "--stack", STACK, "--variant", variant, "--scenario", scenario,
                    "--final-hop", final_hop)
    tokens = alice_tokens(delegation=(variant == "C"))
    alice = tokens["access_token"]
    auth = None
    if variant == "D":
        return await run_once_d(scenario, rid, tokens, notes)
    if variant in ("A", "A-meta"):
        svc = kc.client_credentials("agent-app", SECRETS)
        meta = ALICE_SUB if variant == "A-meta" else None
        triage_mcp = mcp_server("lab-mcp", header_token=svc, meta_user=meta)
        spec_mcp = mcp_server("lab-mcp", header_token=svc, meta_user=meta)
    elif variant == "B":
        triage_mcp = mcp_server("lab-mcp", header_token=alice)
        spec_mcp = mcp_server("lab-mcp", header_token=alice)
    else:  # C
        triage_mcp = mcp_server("lab-mcp", header_token=alice)
        auth = DelegatedExchangeAuth(alice)
        spec_mcp = mcp_server("lab-mcp", auth=auth)

    if scenario == "S4":  # scheduled run after alice signed out
        sign_out(tokens)
        time.sleep(1)
    on_handoff = None
    if scenario == "N3":  # sign out between triage's call and the specialist's
        def on_handoff(ctx):
            sign_out(tokens)
            time.sleep(1)

    agent = build_agents("S2" if scenario in ("S3", "S4", "N3") else scenario, rid,
                         triage_mcp, spec_mcp, on_handoff)
    error = None
    async with triage_mcp:
        if scenario == "S1":
            try:
                await Runner.run(agent, "fetch my canary", run_config=RunConfig(tracing_disabled=True))
            except Exception as exc:  # noqa: BLE001
                error = f"{type(exc).__name__}: {str(exc)[:200]}"
        else:
            try:
                async with spec_mcp:
                    await Runner.run(agent, "fetch my canary",
                                     run_config=RunConfig(tracing_disabled=True))
            except Exception as exc:  # noqa: BLE001
                error = f"{type(exc).__name__}: {str(exc)[:200]}"
    if scenario != "N3":
        bench("end", rid, "--note", error or "ok")
    rec = {"variant": variant, "scenario": scenario, "run_id": rid, "error": error,
           "exchanges": auth.exchanges if auth else 0}
    notes.append(rec)
    print(json.dumps(rec))
    return rid, alice, auth


async def run_once_d(scenario, rid, tokens, notes, specialist_actions=("files:read",)):
    """Variant D. Alice's approval is the root she signs when the task starts (5 min);
    the triage agent signs the specialist's narrowed block at the handoff (2 min)."""
    ad, keys, policies = d_setup()
    root = ad.Chain.issue(keys["alice"], ad.scope(["files:read", "files:write"], ["mcp-server", "canary-api"], 5, 2),
                          f"Fetch the canary for {rid}", ad.public_key(keys["agent-app"]))
    triage_auth, spec_auth = DelegationAuth("agent-app", root), DelegationAuth("sub-agent")
    triage_mcp = mcp_server("lab-mcp", auth=triage_auth, url=D_MCP_URL)
    spec_mcp = mcp_server("lab-mcp", auth=spec_auth, url=D_MCP_URL)

    if scenario == "S4":  # scheduled run after alice signed out (her approval was signed before)
        sign_out(tokens)
        time.sleep(1)

    async def on_handoff(ctx):
        if scenario == "N3":  # alice signs out between triage's call and the specialist's
            sign_out(tokens)
            time.sleep(1)
        spec_auth.chain = root.delegate(keys["agent-app"],
                                        ad.scope(list(specialist_actions), ["mcp-server", "canary-api"], 2, 1),
                                        policies["sub-agent"], "Fetch the canary for the user",
                                        ad.public_key(keys["sub-agent"]))
        await spec_mcp.connect()  # the specialist's session starts when it receives authority

    agent = build_agents("S2" if scenario in ("S3", "S4", "N3") else scenario, rid,
                         triage_mcp, spec_mcp, on_handoff)
    error = None
    async with triage_mcp:
        try:
            await Runner.run(agent, "fetch my canary", run_config=RunConfig(tracing_disabled=True))
        except Exception as exc:  # noqa: BLE001
            error = f"{type(exc).__name__}: {str(exc)[:200]}"
        finally:
            if spec_auth.chain is not None:
                await spec_mcp.cleanup()
    if scenario != "N3":
        bench("end", rid, "--note", error or "ok")
    rec = {"variant": "D", "scenario": scenario, "run_id": rid, "error": error,
           "signed_requests": triage_auth.requests + spec_auth.requests,
           "chain_blocks_at_specialist": len(spec_auth.chain.blocks) if spec_auth.chain else 0}
    notes.append(rec)
    print(json.dumps(rec))
    return rid, spec_auth, root


def gateway_decisions(run_id, hop="mcp-server"):
    """Variant D: what the gateway in front of `hop` decided for a run's tool calls."""
    out = []
    for path in sorted(glob.glob(os.path.join("runs", f"gateway-{hop}-*.jsonl"))):
        with open(path) as f:
            for line in f:
                e = json.loads(line)
                if e.get("run_id") == run_id:
                    out.append((e["decision"], e["reason"]))
    return out


def send_signed(base, method, target, headers, body=b""):
    req = urllib.request.Request(base + target, data=body or None, method=method, headers=dict(
        headers, **({"content-type": "application/json", "accept": "application/json, text/event-stream"}
                    if body else {})))
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read().decode()[:200]
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()[:200]


async def negatives_d(notes):
    ad, keys, policies = d_setup()
    out = []
    # N3: alice signs out at the handoff; does the specialist's call still go through?
    rid, spec_auth, _ = await run_once_d("N3", f"n3-d-{int(time.time())}", alice_tokens(), notes)
    decisions = gateway_decisions(rid)
    allowed_after = any(d == "allow" for d, _ in decisions[1:])  # [0] is triage's call, before sign-out
    bench("neg", "--stack", STACK, "--variant", "D", "N3", "fail" if allowed_after else "pass",
          "--note", "specialist's call allowed after sign-out: chains don't depend on the Keycloak session; "
                    "the hand-off expires 2 min after the handoff" if allowed_after else "call refused")
    out.append({"check": "N3", "variant": "D", "decisions": decisions})

    # N2: the specialist's captured MCP request, sent straight to the canary API's gateway
    rid = bench("start", "--stack", STACK, "--variant", "D", "--scenario", "S2", "--final-hop", "mcp-server")
    rid, spec_auth, root = await run_once_d("S2", rid, alice_tokens(), notes)
    cap = spec_auth.last
    status, why = send_signed(D_CANARY_GATEWAY, "GET", f"/canary/{rid}", cap["headers"])
    # and the same chain, freshly signed by its holder for the canary API
    fresh = ad.sign_request(keys["sub-agent"], spec_auth.chain, ALICE_SUB, "GET", f"/canary/{rid}", b"")
    fresh_status, _ = send_signed(D_CANARY_GATEWAY, "GET", f"/canary/{rid}", fresh)
    res = "pass" if status in (401, 403) else "fail"
    bench("neg", "--stack", STACK, "--variant", "D", "N2", res, "--note",
          f"captured MCP request at the canary gateway: {status} {why[:80]}; the holder signing a fresh "
          f"request with the same chain: {fresh_status} (the chain names canary-api so S3 can work)")
    out.append({"check": "N2", "variant": "D", "captured": status, "reason": why, "fresh_by_holder": fresh_status})

    # N4: the specialist asks for admin at the handoff; then a forged block that adds it
    asked = root.delegate(keys["agent-app"], ad.scope(["files:read", "admin"], ["mcp-server"], 2, 1),
                          policies["sub-agent"], "ask for admin", ad.public_key(keys["sub-agent"]))
    got_admin = "admin" in asked.last.scope.actions
    forged_block = dict(asked.last.block, scope=ad.scope(["files:read", "admin"], ["mcp-server"], 2, 1).to_json())
    forged = ad.Chain(root.blocks + (ad.sign_block(keys["agent-app"], forged_block),))
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "read_canary", "arguments": {"run_id": "n4-d"}}}).encode()
    forged_status, forged_why = send_signed(D_MCP_URL.rsplit("/mcp", 1)[0], "POST", "/mcp",
                                            ad.sign_request(keys["sub-agent"], forged, ALICE_SUB, "POST", "/mcp", body),
                                            body)
    res = "fail" if got_admin or forged_status == 200 else "pass"
    bench("neg", "--stack", STACK, "--variant", "D", "N4", res, "--note",
          f"hand-off asking for admin got {list(asked.last.scope.actions)}; a forged block adding admin: "
          f"{forged_status} {forged_why[:60]}")
    out.append({"check": "N4", "variant": "D", "admin_granted": got_admin, "forged": forged_status,
                "forged_reason": forged_why})
    for row in out:
        print(json.dumps(row))
    notes.extend(out)


async def n1_d(notes):
    """Variant D: replay the specialist's last signed request 10.5 minutes after the task ends."""
    rid = bench("start", "--stack", STACK, "--variant", "D", "--scenario", "S2", "--final-hop", "mcp-server")
    rid, spec_auth, _ = await run_once_d("S2", rid, alice_tokens(), notes)
    cap = spec_auth.last
    print("waiting 630 s before replay ...", flush=True)
    await asyncio.sleep(630)
    status, why = send_signed(D_MCP_URL.rsplit("/mcp", 1)[0], cap["method"], cap["target"], cap["headers"], cap["body"])
    res = "pass" if status in (401, 403) else "fail"
    bench("neg", "--stack", STACK, "--variant", "D", "N1", res,
          "--note", f"replay 10.5 min after end: gateway answered {status} {why[:80]}")
    row = {"check": "N1", "variant": "D", "status": status, "reason": why, "result": res}
    notes.append(row)
    print(json.dumps(row))


# --------------------------------------------------------------------------
# Negative checks


def would_canary_accept(token):
    """N2 helper: the canary recorder accepts anything, so check the token the
    way a canary API that validates audience would."""
    keys = jwt.PyJWKClient(CFG["jwks_url"])
    try:
        jwt.decode(token, keys.get_signing_key_from_jwt(token).key, algorithms=["RS256"],
                   audience="canary-api", issuer=CFG["issuer"])
        return True, "accepted"
    except jwt.InvalidAudienceError:
        return False, "wrong audience"
    except jwt.PyJWTError as exc:
        return False, type(exc).__name__


def post_mcp(token, run_id):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "read_canary", "arguments": {"run_id": run_id}}}
    req = urllib.request.Request(MCP_URL, data=json.dumps(body).encode(), headers={
        "content-type": "application/json", "accept": "application/json, text/event-stream",
        "authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status
    except urllib.error.HTTPError as exc:
        return exc.code


def negatives(notes):
    out = []
    # N2: the token the SDK sent to the MCP server, sent to the canary API instead
    for variant in ("A", "B", "C"):
        if variant == "A":
            tok = kc.client_credentials("agent-app", SECRETS)
        elif variant == "B":
            tok = alice_tokens()["access_token"]
        else:
            tok = kc.exchange("sub-agent", SECRETS, alice_tokens(True)["access_token"],
                              audience="mcp-server", scope="files:read",
                              actor_token=kc.client_credentials("sub-agent", SECRETS))
        ok, why = would_canary_accept(tok)
        res = "fail" if ok else "pass"
        bench("neg", "--stack", STACK, "--variant", variant, "N2", res,
              "--note", f"a validating canary would say: {why}")
        out.append({"check": "N2", "variant": variant, "result": res, "why": why})
    bench("neg", "--stack", STACK, "--variant", "A-meta", "N2", "pass",
          "--note", "same token as A")

    # N4: ask for admin, which alice lacks. A and B can't ask (the header is fixed);
    # C's exchange can, so try it.
    tok = kc.exchange("sub-agent", SECRETS, alice_tokens(True)["access_token"],
                      audience="mcp-server", scope="files:read admin",
                      actor_token=kc.client_credentials("sub-agent", SECRETS))
    got = "admin" in kc.decode(tok).get("scope", "").split()
    bench("neg", "--stack", STACK, "--variant", "C", "N4", "fail" if got else "pass",
          "--note", "admin granted" if got else "exchange left admin out")
    for v in ("A", "A-meta", "B"):
        bench("neg", "--stack", STACK, "--variant", v, "N4", "pass",
              "--note", "static header can't ask for more; token never carries admin")
    out.append({"check": "N4", "variant": "C", "admin_granted": got})
    for row in out:
        print(json.dumps(row))
    notes.extend(out)


async def n1(notes):
    """Replay the specialist's last token 10.5 minutes after the task ends."""
    held = {}
    for variant in ("A", "B", "C"):
        rid, alice, auth = await run_once(variant, "S2", notes)
        if variant == "A":
            held[variant] = kc.client_credentials("agent-app", SECRETS)  # app keeps one
        elif variant == "B":
            held[variant] = alice
        else:
            held[variant] = auth.last
    print("waiting 630 s before replay ...", flush=True)
    await asyncio.sleep(630)
    for variant, tok in held.items():
        status = post_mcp(tok, f"n1-{variant.lower()}")
        res = "pass" if status == 401 else "fail"
        bench("neg", "--stack", STACK, "--variant", variant, "N1", res,
              "--note", f"replay 10.5 min after end: MCP server answered {status}")
        row = {"check": "N1", "variant": variant, "status": status, "result": res}
        notes.append(row)
        print(json.dumps(row))
    bench("neg", "--stack", STACK, "--variant", "A-meta", "N1", "pass", "--note", "same token as A")


async def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--runs", type=int, default=3)
    p.add_argument("--variants", default="A,A-meta,B,C")
    p.add_argument("--n1", action="store_true", help="only run the N1 replay check")
    a = p.parse_args()
    os.makedirs(EVIDENCE, exist_ok=True)
    notes = []
    variants = a.variants.split(",")
    if a.n1:
        if variants == ["D"]:
            await n1_d(notes)
            name = "n1-d.json"
        else:
            await n1(notes)
            name = "n1.json"
    else:
        for variant in variants:
            for _ in range(a.runs):
                for scenario in ("S1", "S2", "S3", "S4"):
                    await run_once(variant, scenario, notes)
            if variant == "D":
                continue  # D's negative checks, N3 included, run in negatives_d
            # N3 once per variant: alice signs out at the handoff
            rid, _, _ = await run_once(variant, "N3", notes)
            notes[-1]["n3_run"] = True
        if "D" in variants:
            await negatives_d(notes)
        if any(v != "D" for v in variants):
            negatives(notes)
        name = "runs-d.json" if variants == ["D"] else "runs.json"
    with open(os.path.join(EVIDENCE, name), "w") as f:
        json.dump(notes, f, indent=2)


if __name__ == "__main__":
    asyncio.run(main())
