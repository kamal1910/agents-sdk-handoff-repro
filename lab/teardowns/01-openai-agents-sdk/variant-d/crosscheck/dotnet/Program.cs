// Cross-check of the Python wire format against the released AgentDelegation package.
//
//   dotnet run -- verify in.json   // .NET verifies a chain + signed request built by Python
//   dotnet run -- make   out.json  // .NET builds a chain + signed request for Python to verify

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AgentDelegation;

if (args is ["verify", string inPath])
{
    JsonNode d = JsonNode.Parse(File.ReadAllText(inPath))!;
    JsonNode h = d["headers"]!;
    string userKey = (string)d["userKey"]!;
    byte[] body = Encoding.UTF8.GetBytes((string)d["body"]!);
    Dictionary<string, Scope> policies = d["policies"]!.AsObject()
        .ToDictionary(p => p.Key, p => p.Value.Deserialize<Scope>(DelegationCrypto.Json)!);

    if (!DelegationChain.TryDecode((string)h["X-Delegation"]!, out DelegationChain chain))
    {
        Console.WriteLine(".NET could not decode the Python chain");
        return 1;
    }
    VerifyResult verified = ChainVerifier.Verify(chain, userKey, DateTimeOffset.UtcNow, new InMemoryAgentPolicyRegistry(policies));
    long ts = long.Parse((string)h["X-Agent-Timestamp"]!, CultureInfo.InvariantCulture);
    RequestProof proof = RequestProof.For((string)d["method"]!, (string)d["target"]!, ts, (string)h["X-Agent-Nonce"]!, null, body);
    bool proofOk = proof.Verify(chain.Last.HolderKey, (string)h["X-Agent-Proof"]!);

    // The full gateway decision, as the delegation gateway makes it.
    DelegationAuthorizer gate = new(new InMemoryBudgetStore(), new InMemoryReceiptLedger(),
        new InMemoryAgentPolicyRegistry(policies), new InMemoryNonceStore(), TimeProvider.System);
    AuthorizationDecision decision = await gate.AuthorizeAsync(new AuthorizationRequest(
        chain, userKey, proof, (string)h["X-Agent-Proof"]!, new ToolAction("files:read", "mcp-server", 0)));
    AuthorizationDecision wrongAudience = await new DelegationAuthorizer(new InMemoryBudgetStore(), new InMemoryReceiptLedger(),
        new InMemoryAgentPolicyRegistry(policies), new InMemoryNonceStore(), TimeProvider.System)
        .AuthorizeAsync(new AuthorizationRequest(chain, userKey, proof, (string)h["X-Agent-Proof"]!,
            new ToolAction("files:read", "canary-api", 0)));

    Console.WriteLine($".NET verifies Python chain: {verified.Ok} ({verified.Reason}); proof: {proofOk}; " +
                      $"gateway decision: {(decision.Allowed ? "allow" : "deny")} ({decision.Reason}); " +
                      $"same chain at canary-api: {(wrongAudience.Allowed ? "allow" : "deny")} ({wrongAudience.Reason})");
    return verified.Ok && proofOk && decision.Allowed && !wrongAudience.Allowed ? 0 : 1;
}

if (args is ["make", string outPath])
{
    using ECDsa user = DelegationCrypto.CreateKey(), triage = DelegationCrypto.CreateKey(), spec = DelegationCrypto.CreateKey();
    DateTimeOffset now = DateTimeOffset.UtcNow;
    Scope triagePolicy = new(["files:read", "files:write"], [Scope.Any], 0m, 2, now.AddHours(1));
    Scope specPolicy = new(["files:read"], [Scope.Any], 0m, 1, now.AddHours(1));
    DelegationChain root = DelegationChain.Issue(user,
        new Scope(["files:read", "files:write"], ["mcp-server", "canary-api"], 0m, 2, now.AddMinutes(5)),
        "Fetch the canary for run x", DelegationCrypto.PublicKey(triage));
    DelegationChain chain = root.Delegate(triage, new Scope(["files:read"], ["mcp-server"], 0m, 1, now.AddMinutes(2)),
        specPolicy, "Fetch the canary", DelegationCrypto.PublicKey(spec));
    string body = """{"action":"files:read","recipient":"mcp-server","amount":0}""";
    long ts = now.ToUnixTimeSeconds();
    string nonce = RequestProof.NewNonce();
    string signature = RequestProof.For("POST", "/mcp", ts, nonce, null, Encoding.UTF8.GetBytes(body)).Sign(spec);

    JsonObject output = new()
    {
        ["userKey"] = DelegationCrypto.PublicKey(user),
        ["policies"] = new JsonObject
        {
            [DelegationCrypto.PublicKey(triage)] = JsonSerializer.SerializeToNode(triagePolicy, DelegationCrypto.Json),
            [DelegationCrypto.PublicKey(spec)] = JsonSerializer.SerializeToNode(specPolicy, DelegationCrypto.Json),
        },
        ["method"] = "POST",
        ["target"] = "/mcp",
        ["body"] = body,
        ["headers"] = new JsonObject
        {
            ["X-User"] = "alice", ["X-Delegation"] = chain.Encode(), ["X-Agent-Timestamp"] = ts.ToString(CultureInfo.InvariantCulture),
            ["X-Agent-Nonce"] = nonce, ["X-Agent-Proof"] = signature,
        },
    };
    File.WriteAllText(outPath, output.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
    Console.WriteLine($".NET made a {chain.Blocks.Count}-block chain and a signed request -> {outPath}");
    return 0;
}

Console.WriteLine("usage: verify <in.json> | make <out.json>");
return 2;
