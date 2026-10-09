using System.Net.Security;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using FluentAssertions;
using Google.Protobuf;
using Spiffe.Cryptography;
using Spiffe.Id;
using Spiffe.Ssl;
using Spiffe.Svid.X509;
using Spiffe.Tests.Helper;
using Spiffe.WorkloadApi.KeyBacked.V1;

namespace Spiffe.Tests.Svid.X509;

public class TestProviderOwnedCngKey
{
    [Fact]
    [SupportedOSPlatform("windows")]
    public void ProviderOwnedCngKeyIsNotExportedOrDeletedBySvidDisposal()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string keyName = $"spiffe-t6-{Guid.NewGuid():N}";
        using CngKey key = CreateNonExportableKey(keyName);
        X509Certificate2 leaf = CreateLeaf(key);
        X509PrivateKeyLease lease = new(leaf, new RSACng(key));
        X509Svid svid = new(
            SpiffeId.FromString("spiffe://example.org/workload"),
            [leaf],
            string.Empty,
            lease);

        Action export = () => leaf.GetRSAPrivateKey()!.ExportPkcs8PrivateKey();
        export.Should().Throw<CryptographicException>();

        svid.Dispose();

        using CngKey reopened = CngKey.Open(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider);
        reopened.KeyName.Should().Be(keyName);
        reopened.Delete();
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void SchannelContextUsesProviderOwnedCertificateWithoutTakingKeyOwnership()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string keyName = $"spiffe-t6-{Guid.NewGuid():N}";
        using CngKey key = CreateNonExportableKey(keyName);
        X509Certificate2 leaf = CreateLeaf(key);
        X509PrivateKeyLease lease = new(leaf, new RSACng(key));
        X509Svid svid = new(
            SpiffeId.FromString("spiffe://example.org/workload"),
            [leaf],
            string.Empty,
            lease);
        using CA ca = CA.Create(TrustDomain.FromString("example.org"));
        TestX509Source source = new(ca.X509Bundle(), svid);

        SslServerAuthenticationOptions options = SpiffeSslConfig.GetTlsServerOptions(source);
        options.ServerCertificateContext!.TargetCertificate.HasPrivateKey.Should().BeTrue();

        svid.Dispose();
        using CngKey reopened = CngKey.Open(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider);
        reopened.Delete();
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void CapabilityResolverFakeDeniesUnauthorizedOpen()
    {
        string keyName = $"spiffe-t6-{Guid.NewGuid():N}";
        using CngKey key = CreateNonExportableKey(keyName);
        X509Certificate2 leaf = CreateLeaf(key);
        ByteString authorizedId = ByteString.CopyFrom(RandomNumberGenerator.GetBytes(32));
        FakeResolver resolver = new(authorizedId, key);

        Action unauthorized = () => resolver.Resolve(
            new KeyCapability { Id = ByteString.CopyFrom(RandomNumberGenerator.GetBytes(32)) },
            leaf);
        unauthorized.Should().Throw<UnauthorizedAccessException>();

        using X509PrivateKeyLease lease = resolver.Resolve(
            new KeyCapability { Id = authorizedId },
            leaf);
        lease.Certificate.HasPrivateKey.Should().BeTrue();

        using CngKey reopened = CngKey.Open(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider);
        reopened.Delete();
    }

    [SupportedOSPlatform("windows")]
    private static CngKey CreateNonExportableKey(string keyName)
    {
        CngKeyCreationParameters parameters = new()
        {
            ExportPolicy = CngExportPolicies.None,
            KeyCreationOptions = CngKeyCreationOptions.OverwriteExistingKey,
            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
        };
        parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(2048), CngPropertyOptions.None));
        return CngKey.Create(CngAlgorithm.Rsa, keyName, parameters);
    }

    [SupportedOSPlatform("windows")]
    internal static X509Certificate2 CreatePublicLeafForResolver(CngKey key)
    {
        using RSA issuerKey = RSA.Create(2048);
        CertificateRequest issuerRequest = new("CN=T6 issuer", issuerKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        issuerRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 issuer = issuerRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));

        using RSA workloadKey = new RSACng(key);
        CertificateRequest request = new("CN=T6 workload", workloadKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        SubjectAlternativeNameBuilder san = new();
        san.AddUri(new Uri("spiffe://example.org/workload"));
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));

        byte[] serial = RandomNumberGenerator.GetBytes(16);
        return request.Create(
            issuer,
            DateTimeOffset.UtcNow.AddMinutes(-1),
            DateTimeOffset.UtcNow.AddMinutes(30),
            serial);
    }

    [SupportedOSPlatform("windows")]
    private static X509Certificate2 CreateLeaf(CngKey key)
    {
        using X509Certificate2 publicCertificate = CreatePublicLeafForResolver(key);
        using RSA workloadKey = new RSACng(key);
        return publicCertificate.CopyWithPrivateKey(workloadKey);
    }

    [SupportedOSPlatform("windows")]
    private sealed class FakeResolver(ByteString authorizedId, CngKey key) : IKeyCapabilityResolver
    {
        public X509PrivateKeyLease Resolve(KeyCapability capability, X509Certificate2 leaf)
        {
            if (capability.Id != authorizedId)
            {
                throw new UnauthorizedAccessException("Capability is not authorized for this workload");
            }

            return new X509PrivateKeyLease(leaf, new RSACng(key));
        }
    }
}
