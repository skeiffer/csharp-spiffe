using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Spiffe.WorkloadApi.KeyBacked.V1;

namespace Spiffe.Cryptography;

/// <summary>
/// Resolves an authorized opaque capability to a provider-owned CNG key.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsCngKeyCapabilityResolver : IKeyCapabilityResolver
{
    private readonly Func<KeyCapability, CngKey> _openAuthorizedKey;

    /// <summary>
    /// Creates a resolver. The supplied broker callback must reauthorize the
    /// capability and caller before returning a CNG key handle.
    /// </summary>
    public WindowsCngKeyCapabilityResolver(Func<KeyCapability, CngKey> openAuthorizedKey)
    {
        _openAuthorizedKey = openAuthorizedKey ?? throw new ArgumentNullException(nameof(openAuthorizedKey));
    }

    /// <inheritdoc />
    public X509PrivateKeyLease Resolve(KeyCapability capability, X509Certificate2 leaf)
    {
        ArgumentNullException.ThrowIfNull(capability);
        ArgumentNullException.ThrowIfNull(leaf);
        if (capability.Mode != KeyOperationMode.LocalReference || capability.Id.IsEmpty)
        {
            throw new CryptographicException("A valid local-reference capability is required");
        }

        CngKey key = _openAuthorizedKey(capability);
        try
        {
            X509Certificate2 associated;
            IDisposable algorithm;
            if (capability.Algorithm == KeyAlgorithm.Rsa2048)
            {
                RSACng rsa = new(key);
                ValidatePublicKey(capability, rsa.ExportSubjectPublicKeyInfo());
                associated = leaf.CopyWithPrivateKey(rsa);
                algorithm = rsa;
            }
            else if (capability.Algorithm is KeyAlgorithm.EcdsaP256 or KeyAlgorithm.EcdsaP384)
            {
                ECDsaCng ecdsa = new(key);
                ValidatePublicKey(capability, ecdsa.ExportSubjectPublicKeyInfo());
                associated = leaf.CopyWithPrivateKey(ecdsa);
                algorithm = ecdsa;
            }
            else
            {
                throw new CryptographicException("Unsupported capability key algorithm");
            }

            return new X509PrivateKeyLease(associated, new CompositeLease(algorithm, key));
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    private static void ValidatePublicKey(KeyCapability capability, byte[] actual)
    {
        if (capability.PublicKey.IsEmpty ||
            !CryptographicOperations.FixedTimeEquals(capability.PublicKey.Span, actual))
        {
            throw new CryptographicException("Capability public key does not match the provider key");
        }
    }

    private sealed class CompositeLease(IDisposable algorithm, IDisposable key) : IDisposable
    {
        public void Dispose()
        {
            algorithm.Dispose();
            key.Dispose();
        }
    }
}
