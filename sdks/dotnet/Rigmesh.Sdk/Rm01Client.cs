using System.Buffers.Binary;
using System.Net.Sockets;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Rigmesh.Sdk;

public sealed record Rm01Frame(JsonNode Header, byte[] Payload);

public sealed record IpcInfo(
    string Schema,
    string Host,
    int Port,
    int Pid,
    string PhpVersion,
    long StartedUnix,
    string TokenFile
);

public sealed class Rm01FramingException(string message) : Exception(message);

public static partial class Rm01Codec
{
    public static readonly byte[] Magic = "RM01"u8.ToArray();
    public const int PrefixBytes = 12;
    public const int DefaultMaxHeaderBytes = 262_144;
    public const int DefaultMaxPayloadBytes = 16_777_216;
    public const string IpcSchema = "rigmesh.ipc.v1";
    public const string IpcHost = "127.0.0.1";
    public const string InfoFile = "ipc.json";
    public const string TokenFile = "ipc-token";

    private static readonly JsonSerializerOptions RelaxedJsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false,
    };

    [GeneratedRegex("^[0-9a-f]{64}$", RegexOptions.CultureInvariant)]
    private static partial Regex TokenRegex();

    public static byte[] EncodeFrame(
        JsonNode header,
        byte[]? payload = null,
        int maxHeaderBytes = DefaultMaxHeaderBytes,
        int maxPayloadBytes = DefaultMaxPayloadBytes)
    {
        ArgumentNullException.ThrowIfNull(header);
        if (maxHeaderBytes <= 0 || maxPayloadBytes < 0)
        {
            throw new Rm01FramingException("Invalid frame size limits.");
        }
        if (header is not JsonObject && header is not JsonArray)
        {
            throw new Rm01FramingException("Frame header must decode to an object/array.");
        }

        var rawJson = header.ToJsonString(RelaxedJsonOptions);
        var escapedJson = EscapeNonAsciiLowercase(rawJson);
        var headerBytes = Encoding.UTF8.GetBytes(escapedJson);
        var payloadBytes = payload ?? [];

        if (headerBytes.Length > maxHeaderBytes)
        {
            throw new Rm01FramingException($"Header exceeds max size ({headerBytes.Length} > {maxHeaderBytes}).");
        }
        if (payloadBytes.Length > maxPayloadBytes)
        {
            throw new Rm01FramingException($"Payload exceeds max size ({payloadBytes.Length} > {maxPayloadBytes}).");
        }

        var wire = new byte[PrefixBytes + headerBytes.Length + payloadBytes.Length];
        Magic.CopyTo(wire, 0);
        BinaryPrimitives.WriteUInt32BigEndian(wire.AsSpan(4, 4), (uint)headerBytes.Length);
        BinaryPrimitives.WriteUInt32BigEndian(wire.AsSpan(8, 4), (uint)payloadBytes.Length);
        headerBytes.CopyTo(wire, PrefixBytes);
        payloadBytes.CopyTo(wire, PrefixBytes + headerBytes.Length);
        return wire;
    }

    public static byte[] EncodeFrame(
        object header,
        byte[]? payload = null,
        int maxHeaderBytes = DefaultMaxHeaderBytes,
        int maxPayloadBytes = DefaultMaxPayloadBytes)
    {
        var node = header is JsonNode jn
            ? jn
            : JsonSerializer.SerializeToNode(header, RelaxedJsonOptions)
              ?? throw new Rm01FramingException("Frame header must decode to an object/array.");
        return EncodeFrame(node, payload, maxHeaderBytes, maxPayloadBytes);
    }

    public static (List<Rm01Frame> Frames, byte[] Remainder) DrainFrames(
        ReadOnlySpan<byte> buffer,
        int maxHeaderBytes = DefaultMaxHeaderBytes,
        int maxPayloadBytes = DefaultMaxPayloadBytes)
    {
        var frames = new List<Rm01Frame>();
        var offset = 0;

        while (buffer.Length - offset >= PrefixBytes)
        {
            if (!buffer.Slice(offset, 4).SequenceEqual(Magic))
            {
                throw new Rm01FramingException("Invalid frame magic.");
            }

            var headerLen = BinaryPrimitives.ReadUInt32BigEndian(buffer.Slice(offset + 4, 4));
            var payloadLen = BinaryPrimitives.ReadUInt32BigEndian(buffer.Slice(offset + 8, 4));

            if (headerLen == 0 || headerLen > (uint)maxHeaderBytes)
            {
                throw new Rm01FramingException($"Frame header length out of bounds: {headerLen}.");
            }
            if (payloadLen > (uint)maxPayloadBytes)
            {
                throw new Rm01FramingException($"Frame payload length out of bounds: {payloadLen}.");
            }

            var frameSizeLong = PrefixBytes + (long)headerLen + payloadLen;
            if (buffer.Length - offset < frameSizeLong)
            {
                break;
            }
            var frameSize = (int)frameSizeLong;

            var headerSpan = buffer.Slice(offset + PrefixBytes, (int)headerLen);
            var payloadBytes = buffer.Slice(offset + PrefixBytes + (int)headerLen, (int)payloadLen).ToArray();

            JsonNode? decoded;
            try
            {
                var headerText = Encoding.UTF8.GetString(headerSpan);
                decoded = JsonNode.Parse(headerText);
            }
            catch (Exception ex) when (ex is JsonException or DecoderFallbackException)
            {
                throw new Rm01FramingException("Malformed JSON frame header.");
            }

            if (decoded is not JsonObject && decoded is not JsonArray)
            {
                throw new Rm01FramingException("Frame header must decode to an object/array.");
            }

            frames.Add(new Rm01Frame(decoded, payloadBytes));
            offset += frameSize;
        }

        var rest = offset > 0 ? buffer.Slice(offset).ToArray() : buffer.ToArray();
        return (frames, rest);
    }

    public static Rm01Frame DecodeSingle(
        ReadOnlySpan<byte> bytes,
        int maxHeaderBytes = DefaultMaxHeaderBytes,
        int maxPayloadBytes = DefaultMaxPayloadBytes)
    {
        var (frames, rest) = DrainFrames(bytes, maxHeaderBytes, maxPayloadBytes);
        if (frames.Count != 1 || rest.Length != 0)
        {
            throw new Rm01FramingException("Expected exactly one complete frame.");
        }
        return frames[0];
    }

    public static IpcInfo ValidateIpcInfo(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw new FormatException("ipc info must be a JSON object");
        }
        if (!element.TryGetProperty("schema", out var schemaProp) || schemaProp.ValueKind != JsonValueKind.String || schemaProp.GetString() != IpcSchema)
        {
            throw new FormatException("schema must equal rigmesh.ipc.v1");
        }
        if (!element.TryGetProperty("host", out var hostProp) || hostProp.ValueKind != JsonValueKind.String || hostProp.GetString() != IpcHost)
        {
            throw new FormatException("host must be literal IPv4 loopback 127.0.0.1");
        }
        if (!element.TryGetProperty("port", out var portProp) || portProp.ValueKind != JsonValueKind.Number || !portProp.TryGetInt32(out var port) || port < 1 || port > 65535)
        {
            throw new FormatException("port must be an integer between 1 and 65535");
        }
        if (!element.TryGetProperty("pid", out var pidProp) || pidProp.ValueKind != JsonValueKind.Number || !pidProp.TryGetInt32(out var pid) || pid < 1)
        {
            throw new FormatException("pid must be a positive integer");
        }
        if (!element.TryGetProperty("token_file", out var tfProp) || tfProp.ValueKind != JsonValueKind.String || !IsBareTokenFilename(tfProp.GetString()))
        {
            throw new FormatException("token_file must be a bare filename without path traversal");
        }

        var phpVersion = element.TryGetProperty("php_version", out var pv) && pv.ValueKind == JsonValueKind.String
            ? pv.GetString() ?? ""
            : "";
        var startedUnix = element.TryGetProperty("started_unix", out var su) && su.ValueKind == JsonValueKind.Number && su.TryGetInt64(out var ts)
            ? ts
            : 0L;

        return new IpcInfo(IpcSchema, IpcHost, port, pid, phpVersion, startedUnix, tfProp.GetString()!);
    }

    public static string ValidateToken(string? token)
    {
        if (string.IsNullOrEmpty(token) || !TokenRegex().IsMatch(token))
        {
            throw new FormatException("token must be exactly 64 lowercase hex characters");
        }
        return token;
    }

    public static IpcInfo ReadIpcInfo(string stateDir)
    {
        AssertNotSymlinkDirectory(stateDir);
        var infoPath = Path.Combine(stateDir, InfoFile);
        AssertNotSymlinkFile(infoPath);
        var raw = File.ReadAllText(infoPath, Encoding.UTF8);
        using var doc = JsonDocument.Parse(raw);
        return ValidateIpcInfo(doc.RootElement);
    }

    public static string ReadIpcToken(string stateDir, string tokenFile = TokenFile)
    {
        if (!IsBareTokenFilename(tokenFile))
        {
            throw new FormatException("token_file must be a bare filename without path traversal");
        }
        AssertNotSymlinkDirectory(stateDir);
        var tokenPath = Path.Combine(stateDir, tokenFile);
        AssertNotSymlinkFile(tokenPath);
        var raw = File.ReadAllText(tokenPath, Encoding.UTF8).Trim();
        return ValidateToken(raw);
    }

    private static bool IsBareTokenFilename(string? name)
    {
        if (string.IsNullOrEmpty(name) || name is "." or "..")
        {
            return false;
        }
        if (name.Contains('/') || name.Contains('\\') || name.Contains(':') || name.Contains('\0'))
        {
            return false;
        }
        return Path.GetFileName(name) == name;
    }

    private static void AssertNotSymlinkDirectory(string dirPath)
    {
        var info = new DirectoryInfo(dirPath);
        if (!info.Exists)
        {
            throw new DirectoryNotFoundException("IPC state directory not found.");
        }
        if (info.LinkTarget is not null || (info.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new UnauthorizedAccessException("Refusing symlink IPC state directory.");
        }
    }

    private static void AssertNotSymlinkFile(string filePath)
    {
        var info = new FileInfo(filePath);
        if (!info.Exists)
        {
            throw new FileNotFoundException("IPC file not found.");
        }
        if (info.LinkTarget is not null || (info.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new UnauthorizedAccessException($"Refusing symlink IPC file: {info.Name}");
        }
    }

    private static string EscapeNonAsciiLowercase(string json)
    {
        var sb = new StringBuilder(json.Length);
        foreach (var ch in json)
        {
            if (ch >= 0x80)
            {
                sb.Append("\\u");
                sb.Append(((int)ch).ToString("x4"));
            }
            else
            {
                sb.Append(ch);
            }
        }
        return sb.ToString();
    }
}

public sealed class Rm01Client
{
    public string Host { get; }
    public int Port { get; }
    public string Token { get; }
    public TimeSpan Timeout { get; }

    public Rm01Client(int port, string token, string host = Rm01Codec.IpcHost, TimeSpan? timeout = null)
    {
        if (host != Rm01Codec.IpcHost)
        {
            throw new ArgumentException("host must be literal IPv4 loopback 127.0.0.1", nameof(host));
        }
        if (port is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(port), "port must be between 1 and 65535.");
        }
        if (string.IsNullOrEmpty(token))
        {
            throw new ArgumentException("rigmesh IPC auth token is required.", nameof(token));
        }

        Host = host;
        Port = port;
        Token = token;
        Timeout = timeout ?? TimeSpan.FromSeconds(2);
    }

    public static Rm01Client FromStateDir(string stateDir, TimeSpan? timeout = null)
    {
        var info = Rm01Codec.ReadIpcInfo(stateDir);
        var token = Rm01Codec.ReadIpcToken(stateDir, info.TokenFile);
        return new Rm01Client(info.Port, token, info.Host, timeout);
    }

    public async Task<Rm01Frame> SendRequestAsync(
        string op,
        JsonObject? parameters = null,
        byte[]? payload = null,
        CancellationToken cancellationToken = default)
    {
        var header = new JsonObject();
        if (parameters is not null)
        {
            foreach (var kv in parameters)
            {
                header[kv.Key] = kv.Value?.DeepClone();
            }
        }
        header["op"] = op;
        header["token"] = Token;

        var wire = Rm01Codec.EncodeFrame(header, payload);

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(Timeout);

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(Host, Port, cts.Token).ConfigureAwait(false);
        await using var stream = tcp.GetStream();
        await stream.WriteAsync(wire, cts.Token).ConfigureAwait(false);
        await stream.FlushAsync(cts.Token).ConfigureAwait(false);

        var prefix = await ReadExactAsync(stream, Rm01Codec.PrefixBytes, cts.Token).ConfigureAwait(false);
        if (!prefix.AsSpan(0, 4).SequenceEqual(Rm01Codec.Magic))
        {
            throw new Rm01FramingException("Invalid frame magic.");
        }
        var headerLen = BinaryPrimitives.ReadUInt32BigEndian(prefix.AsSpan(4, 4));
        var payloadLen = BinaryPrimitives.ReadUInt32BigEndian(prefix.AsSpan(8, 4));
        if (headerLen == 0 || headerLen > Rm01Codec.DefaultMaxHeaderBytes)
        {
            throw new Rm01FramingException($"Frame header length out of bounds: {headerLen}.");
        }
        if (payloadLen > Rm01Codec.DefaultMaxPayloadBytes)
        {
            throw new Rm01FramingException($"Frame payload length out of bounds: {payloadLen}.");
        }

        var body = await ReadExactAsync(stream, (int)(headerLen + payloadLen), cts.Token).ConfigureAwait(false);
        var full = new byte[prefix.Length + body.Length];
        prefix.CopyTo(full, 0);
        body.CopyTo(full, prefix.Length);

        var reply = Rm01Codec.DecodeSingle(full);
        if (reply.Header is not JsonObject obj)
        {
            throw new Rm01FramingException("RM01 reply header must be a JSON object.");
        }
        if (obj.TryGetPropertyValue("error", out var errNode))
        {
            throw new InvalidOperationException(errNode?.ToString() ?? "IPC error");
        }
        return reply;
    }

    public Task<Rm01Frame> StatusAsync(CancellationToken ct = default) => SendRequestAsync("status", null, null, ct);
    public Task<Rm01Frame> InventoryAsync(CancellationToken ct = default) => SendRequestAsync("inventory", null, null, ct);
    public Task<Rm01Frame> MetricsAsync(CancellationToken ct = default) => SendRequestAsync("metrics", null, null, ct);
    public Task<Rm01Frame> CapabilitiesAsync(CancellationToken ct = default) => SendRequestAsync("capabilities", null, null, ct);

    public Task<Rm01Frame> BsmCallAsync(string subOp, JsonObject? parameters = null, byte[]? payload = null, CancellationToken ct = default)
        => SendRequestAsync(subOp.StartsWith("bsm.", StringComparison.Ordinal) ? subOp : $"bsm.{subOp}", parameters, payload, ct);

    public Task<Rm01Frame> BsmStatusAsync(JsonObject? parameters = null, CancellationToken ct = default) => BsmCallAsync("bsm.status", parameters, null, ct);
    public Task<Rm01Frame> BsmStartAsync(JsonObject? parameters = null, CancellationToken ct = default) => BsmCallAsync("bsm.start", parameters, null, ct);
    public Task<Rm01Frame> BsmStopAsync(JsonObject? parameters = null, CancellationToken ct = default) => BsmCallAsync("bsm.stop", parameters, null, ct);
    public Task<Rm01Frame> BsmLogsAsync(JsonObject? parameters = null, CancellationToken ct = default) => BsmCallAsync("bsm.logs", parameters, null, ct);

    public Task<Rm01Frame> JobSubmitAsync(string workloadId, JsonObject? jobParams = null, string? jobId = null, int? timeoutSeconds = null, CancellationToken ct = default)
    {
        var req = new JsonObject { ["workload_id"] = workloadId };
        if (jobParams is not null) req["params"] = jobParams.DeepClone();
        if (!string.IsNullOrEmpty(jobId)) req["job_id"] = jobId;
        if (timeoutSeconds is not null) req["timeout_seconds"] = timeoutSeconds.Value;
        return SendRequestAsync("job.submit", req, null, ct);
    }

    public Task<Rm01Frame> JobStatusAsync(string? jobId = null, string? state = null, int? limit = null, CancellationToken ct = default)
    {
        var req = new JsonObject();
        if (!string.IsNullOrEmpty(jobId)) req["job_id"] = jobId;
        if (!string.IsNullOrEmpty(state)) req["state"] = state;
        if (limit is not null) req["limit"] = limit.Value;
        return SendRequestAsync("job.status", req, null, ct);
    }

    public Task<Rm01Frame> JobLogsAsync(string jobId, int limit = 200, int offset = 0, CancellationToken ct = default)
        => SendRequestAsync("job.logs", new JsonObject { ["job_id"] = jobId, ["limit"] = limit, ["offset"] = offset }, null, ct);

    public Task<Rm01Frame> JobCancelAsync(string jobId, string reason = "canceled", CancellationToken ct = default)
        => SendRequestAsync("job.cancel", new JsonObject { ["job_id"] = jobId, ["reason"] = reason }, null, ct);

    public Task<Rm01Frame> JobArtifactsAsync(string jobId, CancellationToken ct = default)
        => SendRequestAsync("job.artifacts", new JsonObject { ["job_id"] = jobId }, null, ct);

    private static async Task<byte[]> ReadExactAsync(NetworkStream stream, int count, CancellationToken ct)
    {
        var buffer = new byte[count];
        var readTotal = 0;
        while (readTotal < count)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(readTotal, count - readTotal), ct).ConfigureAwait(false);
            if (n == 0)
            {
                throw new IOException("rigmesh IPC server closed connection early.");
            }
            readTotal += n;
        }
        return buffer;
    }
}
