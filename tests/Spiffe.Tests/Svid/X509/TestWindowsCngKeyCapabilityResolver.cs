using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using FluentAssertions;
using Google.Protobuf;
using Spiffe.Cryptography;
using Spiffe.WorkloadApi.KeyBacked.V1;

namespace Spiffe.Tests.Svid.X509;

public class TestWindowsCngKeyCapabilityResolver
{
    [Fact]
    [SupportedOSPlatform("windows")]
    public void ResolverAssociatesAuthorizedNonExportableProviderKey()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string keyName = $"spiffe-t13-{Guid.NewGuid():N}";
        using CngKey created = CreateKey(keyName);
        using RSA publicRsa = new RSACng(created);
        byte[] publicKey = publicRsa.ExportSubjectPublicKeyInfo();
        using var leaf = TestProviderOwnedCngKey.CreatePublicLeafForResolver(created);
        ByteString id = ByteString.CopyFrom(RandomNumberGenerator.GetBytes(32));
        WindowsCngKeyCapabilityResolver resolver = new(capability =>
        {
            if (capability.Id != id)
            {
                throw new UnauthorizedAccessException("Capability was not reauthorized");
            }

            return CngKey.Open(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider);
        });

        using X509PrivateKeyLease lease = resolver.Resolve(new KeyCapability
        {
            Id = id,
            Generation = 1,
            PublicKey = ByteString.CopyFrom(publicKey),
            Algorithm = KeyAlgorithm.Rsa2048,
            Mode = KeyOperationMode.LocalReference,
        },
        leaf);

        lease.Certificate.HasPrivateKey.Should().BeTrue();
        Action export = () => lease.Certificate.GetRSAPrivateKey()!.ExportPkcs8PrivateKey();
        export.Should().Throw<CryptographicException>();
        created.Delete();
    }

    [SupportedOSPlatform("windows")]
    private static CngKey CreateKey(string name)
    {
        CngKeyCreationParameters parameters = new()
        {
            ExportPolicy = CngExportPolicies.None,
            KeyCreationOptions = CngKeyCreationOptions.OverwriteExistingKey,
            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
        };
        parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(2048), CngPropertyOptions.None));
        return CngKey.Create(CngAlgorithm.Rsa, name, parameters);
    }
}
