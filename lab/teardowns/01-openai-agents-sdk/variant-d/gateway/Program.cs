// Variant D gateway: Intersection Authority in front of one lab hop (the MCP server or the canary API).
//
//   dotnet run -- --port 9002 --upstream http://127.0.0.1:9001 --hop mcp-server --keys <public-keys.json> --log runs
//
// Every request must carry a delegation chain that verifies back to the user's key, a request proof signed by
// the chain's last holder, a fresh timestamp and an unused nonce, and the chain's recipients must name this hop.
// MCP tool calls (and canary reads) are authorized as an action with AgentDelegation's DelegationAuthorizer;
// MCP session messages (initialize, tools/list, notifications) get the same chain, proof, nonce and audience
// checks but spend nothing. Allowed requests are forwarded unchanged, so the hop's recorder sees the credential.

using System.Globalization;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Json.Nodes;
using AgentDelegation;
using Microsoft.AspNetCore.Http.Features;

string Arg(string name, string fallback)
{
    int i = Array.IndexOf(args, name);
    return i >= 0 && i + 1 < args.Length ? args[i + 1] : fallback;
}

int port = int.Parse(Arg("--port", "9002"), CultureInfo.InvariantCulture);
Uri upstream = new(Arg("--upstream", "http://127.0.0.1:9001"));
string hop = Arg("--hop", "mcp-server");
string logDir = Arg("--log", "runs");
JsonNode keys = JsonNode.Parse(File.ReadAllText(Arg("--keys", "public-keys.json")))!;

// Users: stable id (alice's Keycloak sub) -> public key. Agents: public key -> standing policy.
Dictionary<string, string> users = keys["users"]!.AsObject().ToDictionary(p => p.Key, p => (string)p.Value!);
Dictionary<string, Scope> policies = keys["agents"]!.AsObject().ToDictionary(
    p => (string)p.Value!["key"]!, p => p.Value!["policy"].Deserialize<Scope>(DelegationCrypto.Json)!);
// MCP tools and the action each one needs.
Dictionary<string, string> toolActions = new() { ["read_canary"] = "files:read" };

TimeProvider time = TimeProvider.System;
TimeSpan skew = TimeSpan.FromMinutes(2);
InMemoryNonceStore nonces = new(time);
InMemoryAgentPolicyRegistry registry = new(policies);
DelegationAuthorizer authorizer = new(new InMemoryBudgetStore(), new InMemoryReceiptLedger(), registry, nonces, time,
                                      receiptSigner: null, maxClockSkew: skew);
HttpClient forward = new(new SocketsHttpHandler { AllowAutoRedirect = false }) { BaseAddress = upstream };
Directory.CreateDirectory(logDir);
string logPath = Path.Combine(logDir, $"gateway-{hop}-{DateTime.UtcNow:yyyyMMdd}.jsonl");
object logLock = new();

WebApplicationBuilder builder = WebApplication.CreateBuilder();
builder.Logging.SetMinimumLevel(LogLevel.Warning);
builder.WebHost.UseUrls($"http://127.0.0.1:{port}");
WebApplication app = builder.Build();

app.Run(async ctx =>
{
    HttpRequest req = ctx.Request;
    req.EnableBuffering();
    using MemoryStream buffer = new();
    await req.Body.CopyToAsync(buffer, ctx.RequestAborted);
    byte[] body = buffer.ToArray();

    string target = ctx.Features.Get<IHttpRequestFeature>()?.RawTarget is { Length: > 0 } raw && raw.StartsWith('/')
        ? raw : $"{req.Path}{req.QueryString}";
    (string Kind, string? Action, string? RunId) call = Classify(req.Method, req.Path, body);
    (bool allowed, int status, string reason) = await DecideAsync(req, target, body, call.Action, ctx.RequestAborted);

    Log(new JsonObject
    {
        ["ts"] = time.GetUtcNow().ToUnixTimeMilliseconds() / 1000.0, ["gateway"] = hop, ["method"] = req.Method,
        ["path"] = target, ["kind"] = call.Kind, ["action"] = call.Action, ["run_id"] = call.RunId,
        ["decision"] = allowed ? "allow" : "deny", ["reason"] = reason,
    });

    if (!allowed)
    {
        ctx.Response.StatusCode = status;
        ctx.Response.ContentType = "application/json";
        await ctx.Response.WriteAsync(JsonSerializer.Serialize(new { error = "delegation_denied", reason }), ctx.RequestAborted);
        return;
    }
    await ForwardAsync(ctx, target, body);
});

Console.WriteLine($"variant D gateway for {hop} on http://127.0.0.1:{port} -> {upstream}  log={logPath}");
await app.RunAsync();
return;

// What the request is: an MCP tool call, an MCP session message, or a canary read.
(string Kind, string? Action, string? RunId) Classify(string method, PathString path, byte[] body)
{
    if (hop == "canary-api" && path.StartsWithSegments("/canary", out PathString rest))
        return ("canary-read", "files:read", rest.Value?.Trim('/').Replace("canary-", ""));
    try
    {
        JsonNode? rpc = body.Length > 0 ? JsonNode.Parse(body) : null;
        if (rpc?["method"]?.GetValue<string>() == "tools/call")
        {
            string tool = rpc["params"]?["name"]?.GetValue<string>() ?? "";
            string? runId = rpc["params"]?["arguments"]?["run_id"]?.GetValue<string>();
            return ("tool-call", toolActions.GetValueOrDefault(tool, $"tool:{tool}"), runId);
        }
        return ("session", null, null);
    }
    catch (JsonException)
    {
        return ("session", null, null);
    }
}

async Task<(bool Allowed, int Status, string Reason)> DecideAsync(HttpRequest req, string target, byte[] body, string? action,
                                                               CancellationToken ct)
{
    string userId = req.Headers[DelegationHeaders.User].ToString();
    if (!users.TryGetValue(userId, out string? userKey)) return (false, 401, "unknown user");
    if (!DelegationChain.TryDecode(req.Headers[DelegationHeaders.Delegation].ToString(), out DelegationChain chain))
        return (false, 401, "missing or malformed delegation chain");
    if (!long.TryParse(req.Headers[DelegationHeaders.Timestamp].ToString(), NumberStyles.None, CultureInfo.InvariantCulture,
                       out long timestamp))
        return (false, 401, "missing or malformed timestamp");

    RequestProof proof = RequestProof.For(req.Method, target, timestamp, req.Headers[DelegationHeaders.Nonce].ToString(),
                                          req.Headers[DelegationHeaders.IdempotencyKey].ToString(), body);
    string signature = req.Headers[DelegationHeaders.Proof].ToString();

    if (action is not null)
    {
        AuthorizationDecision d = await authorizer.AuthorizeAsync(
            new AuthorizationRequest(chain, userKey, proof, signature, new ToolAction(action, hop, 0m)), ct);
        return d.Allowed ? (true, 200, d.Reason) : (false, 403, d.Reason);
    }

    // Session messages: same chain, audience, proof, freshness and nonce checks; nothing is spent.
    DateTimeOffset now = time.GetUtcNow();
    VerifyResult v = ChainVerifier.Verify(chain, userKey, now, registry);
    if (!v.Ok) return (false, 403, v.Reason);
    if (!v.Scope!.Recipients.Contains(hop) && !v.Scope.Recipients.Contains(Scope.Any))
        return (false, 403, "recipient not allowed");
    DateTimeOffset signedAt = DateTimeOffset.FromUnixTimeSeconds(timestamp);
    if ((now - signedAt).Duration() > skew) return (false, 401, "stale request");
    if (!proof.Verify(v.HolderKey!, signature)) return (false, 401, "invalid proof");
    if (!await nonces.TryUseAsync($"{v.HolderKey}:{proof.Nonce}", signedAt + skew, ct)) return (false, 401, "replayed request");
    return (true, 200, "ok");
}

async Task ForwardAsync(HttpContext ctx, string target, byte[] body)
{
    using HttpRequestMessage msg = new(new HttpMethod(ctx.Request.Method), target);
    if (body.Length > 0 || ctx.Request.ContentLength > 0) msg.Content = new ByteArrayContent(body);
    foreach ((string name, Microsoft.Extensions.Primitives.StringValues values) in ctx.Request.Headers)
    {
        if (name.Equals("Host", StringComparison.OrdinalIgnoreCase) || name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)
            || name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) || name.Equals("Connection", StringComparison.OrdinalIgnoreCase))
            continue;
        if (!msg.Headers.TryAddWithoutValidation(name, values.ToArray()) && msg.Content is not null)
            msg.Content.Headers.TryAddWithoutValidation(name, values.ToArray());
    }
    using HttpResponseMessage res = await forward.SendAsync(msg, HttpCompletionOption.ResponseHeadersRead, ctx.RequestAborted);
    ctx.Response.StatusCode = (int)res.StatusCode;
    foreach (KeyValuePair<string, IEnumerable<string>> header in res.Headers.Concat(res.Content.Headers))
    {
        if (header.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase)) continue;
        ctx.Response.Headers[header.Key] = header.Value.ToArray();
    }
    await res.Content.CopyToAsync(ctx.Response.Body, ctx.RequestAborted);
}

void Log(JsonObject entry)
{
    lock (logLock) File.AppendAllText(logPath, entry.ToJsonString() + "\n");
}
