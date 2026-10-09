using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Spiffe.Bundle.X509;
using Spiffe.Cryptography;
using Spiffe.Id;
using Spiffe.Svid.X509;
using Spiffe.Util;
using Spiffe.WorkloadApi.KeyBacked.V1;

#pragma warning disable CS1591, SA1117, SA1118, SA1513, S3358

namespace Spiffe.WorkloadApi;

/// <summary>
/// Client for the experimental opaque key-backed workload API.
/// </summary>
public sealed class KeyBackedWorkloadApiClient
{
    private readonly X509KeyBackedWorkloadAPI.X509KeyBackedWorkloadAPIClient _client;
    private readonly IKeyCapabilityResolver _resolver;
    private readonly Action<KeyBackedWorkloadApiEvent>? _reportEvent;
    private readonly string _correlationId;
    private readonly string _runId;

    /// <summary>
    /// Creates a key-backed workload API client over an already-local channel.
    /// Diagnostics are inert unless a reporter is explicitly supplied.
    /// </summary>
    public KeyBackedWorkloadApiClient(
        X509KeyBackedWorkloadAPI.X509KeyBackedWorkloadAPIClient client,
        IKeyCapabilityResolver resolver,
        Action<KeyBackedWorkloadApiEvent>? reportEvent = null,
        string? correlationId = null,
        string? runId = null)
    {
        _client = client ?? throw new ArgumentNullException(nameof(client));
        _resolver = resolver ?? throw new ArgumentNullException(nameof(resolver));
        _reportEvent = reportEvent;
        _correlationId = SanitizeIdentifier(correlationId);
        _runId = SanitizeIdentifier(runId);
    }

    /// <summary>
    /// Watches updates and activates strictly increasing generations.
    /// </summary>
    public async Task WatchAsync(KeyBackedX509Source source, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        Stopwatch watch = Stopwatch.StartNew();
        string requestId = $"watch-{Guid.NewGuid():N}";
        Report(requestId, "channel_create", "watch", "success", "local_channel", watch.Elapsed);
        Report(requestId, "watch_start", "watch", "started", "stream_open", watch.Elapsed);
        try
        {
            Metadata? headers = null;
            if (_reportEvent is not null)
            {
                headers = new Metadata
                {
                    { "x-spiffe-correlation-id", _correlationId },
                    { "x-spiffe-request-id", requestId },
                };
            }
            using AsyncServerStreamingCall<X509KeyBackedSVIDResponse> call =
                _client.FetchX509SVIDs(
                    new Empty(),
                    headers: headers,
                    cancellationToken: cancellationToken);
            await foreach (X509KeyBackedSVIDResponse response in
                call.ResponseStream.ReadAllAsync(cancellationToken))
            {
                Stopwatch responseWatch = Stopwatch.StartNew();
                bool protocolVersionValid = response.ProtocolVersion == ProtocolVersion.V1;
                int responseCount = response.Svids.Count;
                string responseSizeCategory = GetSizeCategory(response.CalculateSize());
                Report(requestId, "watch_response", "receive", "received", "bounded_message",
                    responseWatch.Elapsed, responseCount, responseSizeCategory, protocolVersionValid);
                Report(
                    requestId,
                    "response_validate",
                    "validate",
                    protocolVersionValid && responseCount > 0 ? "success" : "deny",
                    !protocolVersionValid
                        ? "protocol_version_invalid"
                        : responseCount == 0 ? "response_empty" : "bounded_response",
                    responseWatch.Elapsed,
                    responseCount,
                    responseSizeCategory,
                    protocolVersionValid);
                if (!protocolVersionValid)
                {
                    throw new InvalidOperationException(
                        "Unsupported key-backed workload API protocol version");
                }
                if (responseCount == 0)
                {
                    throw new InvalidOperationException(
                        "Key-backed workload API returned no SVIDs");
                }

                X509KeyBackedSVID message = response.Svids[0];
                bool referencePresent = !message.Key.Id.IsEmpty;
                string referenceType = message.Key.Mode.ToString();
                string referenceSizeCategory = GetSizeCategory(message.Key.Id.Length);
                X509Certificate2Collection certificates =
                    Crypto.ParseCertificates(message.X509Svid.Span);
                Report(requestId, "watch_decode", "decode", "success",
                    referencePresent ? "opaque_reference_present" : "opaque_reference_absent",
                    responseWatch.Elapsed, responseCount, responseSizeCategory,
                    protocolVersionValid, referencePresent, referenceType,
                    referenceSizeCategory);
                Report(requestId, "provider_construct", "resolve", "started", "provider_backed",
                    responseWatch.Elapsed, responseCount, responseSizeCategory,
                    protocolVersionValid, referencePresent, referenceType,
                    referenceSizeCategory);
                X509PrivateKeyLease lease = _resolver.Resolve(message.Key, certificates[0]);
                Report(requestId, "provider_certificate", "resolve", "success", "provider_backed",
                    responseWatch.Elapsed, responseCount, responseSizeCategory,
                    protocolVersionValid, referencePresent, referenceType,
                    referenceSizeCategory);
                certificates[0].Dispose();
                certificates[0] = lease.Certificate;
                X509Svid svid = new(
                    SpiffeId.FromString(message.SpiffeId),
                    certificates,
                    message.Hint,
                    lease);
                TrustDomain trustDomain = svid.Id.TrustDomain;
                X509Bundle bundle =
                    new(trustDomain, Crypto.ParseCertificates(message.Bundle.Span));
                Report(requestId, "callback_publication", "publish", "started", "source_apply",
                    responseWatch.Elapsed, responseCount, responseSizeCategory,
                    protocolVersionValid, referencePresent, referenceType,
                    referenceSizeCategory);
                source.Apply(
                    svid,
                    new X509BundleSet(
                        new Dictionary<TrustDomain, X509Bundle> { [trustDomain] = bundle }),
                    message.Key.Generation);
                Report(requestId, "publication_result", "publish", "success", "source_applied",
                    responseWatch.Elapsed, responseCount, responseSizeCategory,
                    protocolVersionValid, referencePresent, referenceType,
                    referenceSizeCategory);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            Report(requestId, "watch_cancelled", "watch", "cancelled", "caller_cancelled",
                watch.Elapsed);
            throw;
        }
        catch (Exception exception) when (
            exception is RpcException or InvalidOperationException or CryptographicException)
        {
            Report(requestId, "watch_error", "watch", "failed", ErrorCategory(exception),
                watch.Elapsed);
            throw;
        }
        finally
        {
            Report(requestId, "provider_dispose", "dispose", "completed",
                "stream_scope_disposed", watch.Elapsed);
        }
    }

    private void Report(
        string requestId,
        string stage,
        string operation,
        string result,
        string category,
        TimeSpan elapsed,
        int responseCount = 0,
        string responseSizeCategory = "none",
        bool protocolVersionValid = false,
        bool referencePresent = false,
        string referenceType = "none",
        string referenceSizeCategory = "empty") =>
        _reportEvent?.Invoke(KeyBackedWorkloadApiEvent.Create(
            _runId,
            _correlationId,
            requestId,
            stage,
            operation,
            result,
            elapsed,
            category,
            referencePresent,
            responseCount,
            responseSizeCategory,
            protocolVersionValid,
            referenceType,
            referenceSizeCategory));

    private static string GetSizeCategory(int size) => size switch
    {
        <= 0 => "empty",
        <= 16 * 1024 => "small",
        <= 64 * 1024 => "medium",
        _ => "large",
    };

    private static string SanitizeIdentifier(string? value)
    {
        if (!string.IsNullOrWhiteSpace(value) &&
            value.Length <= 96 &&
            value.All(character =>
                char.IsAsciiLetterOrDigit(character) ||
                character is '-' or '_'))
        {
            return value;
        }
        return Guid.NewGuid().ToString("N");
    }

    private static string ErrorCategory(Exception exception) => exception switch
    {
        RpcException rpc => $"grpc_{rpc.StatusCode.ToString().ToLowerInvariant()}",
        CryptographicException => "cryptographic_failure",
        InvalidOperationException => "protocol_failure",
        _ => "unknown",
    };
}

/// <summary>
/// Provider-neutral, sanitized progress for key-backed workload API watches.
/// </summary>
public sealed record KeyBackedWorkloadApiEvent(
    string SchemaVersion,
    DateTimeOffset TimestampUtc,
    double MonotonicElapsedMs,
    string RunId,
    string CorrelationId,
    string RequestId,
    string Component,
    string Stage,
    string Operation,
    string Result,
    double DurationMs,
    int Attempt,
    string ErrorCategory,
    IReadOnlyDictionary<string, object> Metadata,
    bool ReferencePresent,
    int ResponseCount,
    string ResponseSizeCategory,
    bool ProtocolVersionValid,
    string ReferenceType,
    string ReferenceSizeCategory)
{
    public static KeyBackedWorkloadApiEvent Create(
        string? runId,
        string? correlationId,
        string? requestId,
        string stage,
        string operation,
        string result,
        TimeSpan elapsed,
        string errorCategory = "none",
        bool referencePresent = false,
        int responseCount = 0,
        string responseSizeCategory = "none",
        bool protocolVersionValid = false,
        string referenceType = "none",
        string referenceSizeCategory = "empty") =>
        new(
            "spire.workloadkey.watch.v1",
            DateTimeOffset.UtcNow,
            Math.Max(0, elapsed.TotalMilliseconds),
            Sanitize(runId),
            Sanitize(correlationId),
            Sanitize(requestId),
            "csharp-key-backed-sdk",
            stage,
            operation,
            result,
            Math.Max(0, elapsed.TotalMilliseconds),
            1,
            result is "failed" or "deny" ? errorCategory : "none",
            new Dictionary<string, object>
            {
                ["category"] = errorCategory,
                ["reference_present"] = referencePresent,
                ["response_count"] = responseCount,
                ["response_size_category"] = responseSizeCategory,
                ["protocol_version_valid"] = protocolVersionValid,
                ["reference_type"] = referenceType,
                ["reference_size_category"] = referenceSizeCategory,
            },
            referencePresent,
            responseCount,
            responseSizeCategory,
            protocolVersionValid,
            referenceType,
            referenceSizeCategory);

    private static string Sanitize(string? value) =>
        !string.IsNullOrWhiteSpace(value) &&
        value.Length <= 96 &&
        value.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_')
            ? value
            : Guid.NewGuid().ToString("N");
}

#pragma warning restore CS1591, SA1117, SA1118, SA1513, S3358
