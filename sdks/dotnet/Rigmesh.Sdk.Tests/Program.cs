using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Rigmesh.Sdk;

static void Assert(bool cond, string message)
{
    if (!cond)
    {
        throw new InvalidOperationException($"Assertion failed: {message}");
    }
}

static string FindConformancePath()
{
    var dir = new DirectoryInfo(AppContext.BaseDirectory);
    while (dir is not null)
    {
        var candidate = Path.Combine(dir.FullName, "sdks", "conformance", "rm01-conformance.json");
        if (File.Exists(candidate))
        {
            return candidate;
        }
        var alt = Path.Combine(dir.FullName, "conformance", "rm01-conformance.json");
        if (File.Exists(alt))
        {
            return alt;
        }
        dir = dir.Parent;
    }
    throw new FileNotFoundException("Could not locate sdks/conformance/rm01-conformance.json");
}

var specPath = FindConformancePath();
var specText = File.ReadAllText(specPath, Encoding.UTF8);
using var specDoc = JsonDocument.Parse(specText);
var root = specDoc.RootElement;

var passed = 0;

// 1. Valid frames exact wire_hex + round-trip
var validFrames = root.GetProperty("valid_frames");
var streamBytes = new List<byte>();
foreach (var vec in validFrames.EnumerateArray())
{
    var name = vec.GetProperty("name").GetString()!;
    var headerNode = JsonNode.Parse(vec.GetProperty("header").GetRawText())!;
    var payload = Convert.FromBase64String(vec.GetProperty("payload_base64").GetString()!);
    var expectedWire = Convert.FromHexString(vec.GetProperty("wire_hex").GetString()!);

    var encoded = Rm01Codec.EncodeFrame(headerNode, payload);
    Assert(encoded.AsSpan().SequenceEqual(expectedWire),
        $"wire_hex mismatch for {name}: got {Convert.ToHexString(encoded).ToLowerInvariant()}");

    var decoded = Rm01Codec.DecodeSingle(expectedWire);
    Assert(JsonNode.DeepEquals(decoded.Header, headerNode), $"header mismatch for {name}");
    Assert(decoded.Payload.AsSpan().SequenceEqual(payload), $"payload mismatch for {name}");
    streamBytes.AddRange(encoded);
    passed++;
}
Console.WriteLine($"PASS valid_frames ({passed})");

// 2. Drain partial + concatenated
var buf = Array.Empty<byte>();
var drained = new List<Rm01Frame>();
var fullStream = streamBytes.ToArray();
for (var i = 0; i < fullStream.Length; i += 6)
{
    var take = Math.Min(6, fullStream.Length - i);
    var next = new byte[buf.Length + take];
    buf.CopyTo(next, 0);
    fullStream.AsSpan(i, take).CopyTo(next.AsSpan(buf.Length));
    var (frames, rest) = Rm01Codec.DrainFrames(next);
    drained.AddRange(frames);
    buf = rest;
}
Assert(buf.Length == 0, "leftover bytes after streaming drain");
Assert(drained.Count == validFrames.GetArrayLength(), "drained frame count mismatch");
Console.WriteLine($"PASS drain_streaming ({drained.Count})");

// 3. Invalid frames exact error messages
var invalidCount = 0;
foreach (var vec in root.GetProperty("invalid_frames").EnumerateArray())
{
    var name = vec.GetProperty("name").GetString()!;
    var wire = Convert.FromHexString(vec.GetProperty("wire_hex").GetString()!);
    var expectedError = vec.GetProperty("expected_error").GetString()!;
    string? actualError = null;
    try
    {
        Rm01Codec.DecodeSingle(wire);
    }
    catch (Rm01FramingException ex)
    {
        actualError = ex.Message;
    }
    Assert(actualError == expectedError, $"invalid_frame {name}: expected '{expectedError}', got '{actualError}'");
    invalidCount++;
}
Console.WriteLine($"PASS invalid_frames ({invalidCount})");

// 4. ipc_info valid + invalid
var validInfoEl = root.GetProperty("ipc_info_valid");
var info = Rm01Codec.ValidateIpcInfo(validInfoEl);
Assert(info.Host == "127.0.0.1" && info.Port == 47821, "ipc_info_valid mismatch");
var badInfoCount = 0;
foreach (var vec in root.GetProperty("ipc_info_invalid").EnumerateArray())
{
    var name = vec.GetProperty("name").GetString()!;
    var threw = false;
    try
    {
        Rm01Codec.ValidateIpcInfo(vec.GetProperty("info"));
    }
    catch (FormatException)
    {
        threw = true;
    }
    Assert(threw, $"ipc_info_invalid {name} was not rejected");
    badInfoCount++;
}
Console.WriteLine($"PASS ipc_info ({badInfoCount} invalid rejected)");

// 5. ipc_token valid + invalid
var validToken = root.GetProperty("ipc_token_valid").GetString()!;
Assert(Rm01Codec.ValidateToken(validToken) == validToken, "valid token rejected");
var badTokCount = 0;
foreach (var vec in root.GetProperty("ipc_token_invalid").EnumerateArray())
{
    var name = vec.GetProperty("name").GetString()!;
    var threw = false;
    try
    {
        Rm01Codec.ValidateToken(vec.GetProperty("token").GetString());
    }
    catch (FormatException)
    {
        threw = true;
    }
    Assert(threw, $"ipc_token_invalid {name} was not rejected");
    badTokCount++;
}
Console.WriteLine($"PASS ipc_token ({badTokCount} invalid rejected)");

// 6. Symlink refusal
var symlinkDir = Path.Combine(Path.GetTempPath(), $"rigmesh-dotnet-sym-{Guid.NewGuid():N}");
Directory.CreateDirectory(symlinkDir);
try
{
    var realInfo = Path.Combine(symlinkDir, "real.json");
    var realTok = Path.Combine(symlinkDir, "real-tok");
    File.WriteAllText(realInfo, validInfoEl.GetRawText(), Encoding.UTF8);
    File.WriteAllText(realTok, validToken, Encoding.UTF8);
    File.CreateSymbolicLink(Path.Combine(symlinkDir, "ipc.json"), realInfo);
    File.CreateSymbolicLink(Path.Combine(symlinkDir, "ipc-token"), realTok);

    var infoRefused = false;
    try { Rm01Codec.ReadIpcInfo(symlinkDir); } catch (UnauthorizedAccessException) { infoRefused = true; }
    Assert(infoRefused, "symlink ipc.json was not refused");

    var tokRefused = false;
    try { Rm01Codec.ReadIpcToken(symlinkDir); } catch (UnauthorizedAccessException) { tokRefused = true; }
    Assert(tokRefused, "symlink ipc-token was not refused");
    Console.WriteLine("PASS symlink_refusal");
}
finally
{
    Directory.Delete(symlinkDir, true);
}

// 7. Loopback TCP mock round-trip with bsm.* & job.* helpers
var listener = new TcpListener(IPAddress.Loopback, 0);
listener.Start();
var port = ((IPEndPoint)listener.LocalEndpoint).Port;
var jobs = new Dictionary<string, JsonObject>();

var serverTask = Task.Run(async () =>
{
    for (var i = 0; i < 7; i++)
    {
        using var conn = await listener.AcceptTcpClientAsync();
        await using var stream = conn.GetStream();
        var readBuf = new byte[4096];
        var acc = new List<byte>();
        while (true)
        {
            var n = await stream.ReadAsync(readBuf);
            if (n == 0) break;
            acc.AddRange(readBuf.AsSpan(0, n));
            var (frames, _) = Rm01Codec.DrainFrames(acc.ToArray());
            if (frames.Count == 0) continue;

            var hdr = frames[0].Header.AsObject();
            var op = hdr["op"]!.GetValue<string>();
            var tok = hdr["token"]?.GetValue<string>();
            JsonObject reply;
            if (tok != validToken)
            {
                reply = new JsonObject { ["error"] = "unauthorized" };
            }
            else if (op == "status")
            {
                reply = new JsonObject { ["ok"] = true, ["schema"] = "rigmesh.node.status.v1" };
            }
            else if (op == "bsm.status")
            {
                reply = new JsonObject { ["ok"] = true, ["service"] = "running" };
            }
            else if (op == "job.submit")
            {
                var jid = hdr["job_id"]?.GetValue<string>() ?? "job_dn_1";
                var job = new JsonObject { ["job_id"] = jid, ["workload_id"] = hdr["workload_id"]!.GetValue<string>(), ["state"] = "queued" };
                jobs[jid] = job;
                reply = new JsonObject { ["ok"] = true, ["job"] = job.DeepClone() };
            }
            else if (op == "job.status")
            {
                reply = new JsonObject { ["ok"] = true, ["job"] = jobs[hdr["job_id"]!.GetValue<string>()].DeepClone() };
            }
            else if (op == "job.logs")
            {
                reply = new JsonObject { ["ok"] = true, ["lines"] = new JsonArray(new JsonObject { ["message"] = "ready" }) };
            }
            else if (op == "job.artifacts")
            {
                reply = new JsonObject { ["ok"] = true, ["artifacts"] = new JsonArray(new JsonObject { ["checkpoint_id"] = "ckpt_dn1" }) };
            }
            else if (op == "job.cancel")
            {
                var j = jobs[hdr["job_id"]!.GetValue<string>()];
                j["state"] = "canceled";
                reply = new JsonObject { ["ok"] = true, ["job"] = j.DeepClone() };
            }
            else
            {
                reply = new JsonObject { ["error"] = "unknown op" };
            }

            var outWire = Rm01Codec.EncodeFrame(reply);
            await stream.WriteAsync(outWire);
            await stream.FlushAsync();
            break;
        }
    }
});

var ipcDir = Path.Combine(Path.GetTempPath(), $"rigmesh-dotnet-ipc-{Guid.NewGuid():N}");
Directory.CreateDirectory(ipcDir);
try
{
    var ipcJson = new JsonObject
    {
        ["schema"] = "rigmesh.ipc.v1",
        ["host"] = "127.0.0.1",
        ["port"] = port,
        ["pid"] = Environment.ProcessId,
        ["token_file"] = "ipc-token",
    };
    File.WriteAllText(Path.Combine(ipcDir, "ipc.json"), ipcJson.ToJsonString(), Encoding.UTF8);
    File.WriteAllText(Path.Combine(ipcDir, "ipc-token"), validToken, Encoding.UTF8);

    var client = Rm01Client.FromStateDir(ipcDir, TimeSpan.FromSeconds(3));
    Assert((await client.StatusAsync()).Header["ok"]!.GetValue<bool>(), "status ok");
    Assert((await client.BsmStatusAsync()).Header["service"]!.GetValue<string>() == "running", "bsm.status");
    Assert((await client.JobSubmitAsync("demo.dn", new JsonObject { ["x"] = 1 }, "job_dn1")).Header["job"]!["state"]!.GetValue<string>() == "queued", "job.submit");
    Assert((await client.JobStatusAsync("job_dn1")).Header["job"]!["workload_id"]!.GetValue<string>() == "demo.dn", "job.status");
    Assert((await client.JobLogsAsync("job_dn1")).Header["lines"]![0]!["message"]!.GetValue<string>() == "ready", "job.logs");
    Assert((await client.JobArtifactsAsync("job_dn1")).Header["artifacts"]![0]!["checkpoint_id"]!.GetValue<string>() == "ckpt_dn1", "job.artifacts");
    Assert((await client.JobCancelAsync("job_dn1", "done")).Header["job"]!["state"]!.GetValue<string>() == "canceled", "job.cancel");
    await serverTask;
    Console.WriteLine("PASS loopback_mock_round_trip (7 ops)");
}
finally
{
    listener.Stop();
    Directory.Delete(ipcDir, true);
}

Console.WriteLine("ALL .NET RM01 CONFORMANCE TESTS PASSED (measured)");
