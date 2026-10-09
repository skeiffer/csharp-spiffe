using System.Text.RegularExpressions;
using FluentAssertions;
using Spiffe.WorkloadApi;
using Spiffe.WorkloadApi.KeyBacked.V1;

namespace Spiffe.Tests.WorkloadApi;

public class TestKeyBackedProtocolContract
{
    [Fact]
    public void ExperimentalV1ContractContainsNoPrivateKeyField()
    {
        string path = Path.GetFullPath(
            Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "src", "Proto", "x509-key-backed-workload.proto"));
        string contract = File.ReadAllText(path);

        contract.Should().Contain("package spire.agent.workloadkey.v1");
        contract.Should().Contain("ProtocolVersion protocol_version = 1");
        contract.Should().Contain("PROTOCOL_VERSION_V1 = 1");
        contract.Should().Contain("KEY_OPERATION_MODE_LOCAL_REFERENCE = 1");
        contract.Should().Contain("KEY_OPERATION_MODE_REMOTE_SIGN = 2");
        contract.Should().NotContain("LOCAL_CNG");
        contract.Should().NotContain("AGENT_SIGN_RPC");
        string normalized = contract.ToLowerInvariant();
        normalized.Should().NotContain("hse");
        normalized.Should().NotContain("keyguard");
        normalized.Should().NotContain("ncrypt");
        Regex.IsMatch(
            contract,
            @"(?m)^\s*bytes\s+(private_key|x509_svid_key|pkcs8|pfx)\s*=",
            RegexOptions.CultureInvariant).Should().BeFalse();
    }

    [Fact]
    public void GeneratedCapabilityCarriesGenerationAndPublicKeyOnly()
    {
        KeyCapability capability = new()
        {
            Generation = 9,
            PublicKey = Google.Protobuf.ByteString.CopyFrom([1, 2, 3]),
            Mode = KeyOperationMode.LocalReference,
        };

        capability.Generation.Should().Be(9);
        capability.PublicKey.Should().NotBeEmpty();
        KeyCapability.Descriptor.Fields.InDeclarationOrder()
            .Select(field => field.Name)
            .Should().NotContain(name => name.Contains("private", StringComparison.OrdinalIgnoreCase)
                                      || name.Contains("pkcs8", StringComparison.OrdinalIgnoreCase)
                                      || name.Contains("pfx", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void ClientDefinesProviderNeutralSanitizedWatchTelemetry()
    {
        string path = Path.GetFullPath(
            Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "src", "Spiffe", "WorkloadApi", "KeyBackedWorkloadApiClient.cs"));
        string source = File.ReadAllText(path);

        foreach (string stage in new[]
        {
            "channel_create",
            "watch_start",
            "watch_response",
            "response_validate",
            "watch_decode",
            "provider_construct",
            "provider_certificate",
            "callback_publication",
            "publication_result",
            "provider_dispose",
            "watch_cancelled",
            "watch_error",
        })
        {
            source.Should().Contain(stage);
        }

        source.Should().Contain("CorrelationId");
        source.Should().Contain("RequestId");
        source.Should().Contain("Elapsed");
        source.Should().Contain("ResponseCount");
        source.Should().Contain("ResponseSizeCategory");
        source.Should().Contain("ProtocolVersionValid");
        source.Should().Contain("SchemaVersion");
        source.Should().Contain("TimestampUtc");
        source.Should().Contain("RunId");
        source.Should().Contain("Component");
        source.Should().Contain("Operation");
        source.Should().Contain("Attempt");
        source.Should().Contain("ErrorCategory");
        source.Should().Contain("Metadata");
        source.Should().Contain("ReferenceType");
        source.Should().Contain("ReferenceSizeCategory");
        source.Should().Contain("x-spiffe-correlation-id");
        source.Should().Contain("x-spiffe-request-id");
        source.Should().NotContain("KeyReference}");
        source.Should().NotContain("PrivateKey}");
        source.Should().NotContain("RequestBody");
        source.Should().NotContain("ResponseBody");
        source.Should().NotContain("CapabilityValue");
        source.ToLowerInvariant().Should().NotContain("keyguard");
        source.ToLowerInvariant().Should().NotContain("ncrypt");
    }

    [Fact]
    public void EventContractGeneratesFallbackIdentifiersAndCarriesNoSecrets()
    {
        KeyBackedWorkloadApiEvent telemetry = KeyBackedWorkloadApiEvent.Create(
            runId: null,
            correlationId: null,
            requestId: null,
            stage: "watch_start",
            operation: "watch",
            result: "started",
            elapsed: TimeSpan.FromMilliseconds(4));

        telemetry.SchemaVersion.Should().Be("spire.workloadkey.watch.v1");
        telemetry.TimestampUtc.Should().NotBe(default);
        telemetry.RunId.Should().NotBeNullOrWhiteSpace();
        telemetry.CorrelationId.Should().NotBeNullOrWhiteSpace();
        telemetry.RequestId.Should().NotBeNullOrWhiteSpace();
        telemetry.Component.Should().Be("csharp-key-backed-sdk");
        telemetry.Attempt.Should().BeGreaterThan(0);
        telemetry.ErrorCategory.Should().NotBeNullOrWhiteSpace();

        string serialized = System.Text.Json.JsonSerializer.Serialize(telemetry);
        foreach (string prohibited in new[]
        {
            "privateKey", "rawKey", "keyBlob", "capabilityValue", "keyReference",
            "accessToken", "refreshToken", "requestBody", "responseBody",
            "certificateBody", "csrBody", "credential",
        })
        {
            serialized.Should().NotContain(prohibited);
        }
    }
}
