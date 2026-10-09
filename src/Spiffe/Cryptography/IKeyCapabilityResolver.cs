using System.Security.Cryptography.X509Certificates;
using Spiffe.WorkloadApi.KeyBacked.V1;

namespace Spiffe.Cryptography;

/// <summary>
/// Resolves an attested opaque capability into a provider-owned certificate lease.
/// </summary>
public interface IKeyCapabilityResolver
{
    /// <summary>
    /// Associates the capability's provider-owned key with the leaf certificate.
    /// </summary>
    X509PrivateKeyLease Resolve(KeyCapability capability, X509Certificate2 leaf);
}
