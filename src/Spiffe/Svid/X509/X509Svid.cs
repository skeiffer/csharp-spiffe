using System.Security.Cryptography.X509Certificates;
using Spiffe.Cryptography;
using Spiffe.Id;
using Spiffe.Util;

namespace Spiffe.Svid.X509;

/// <summary>
/// Represents a SPIFFE X.509 SVID.
/// <br/>
/// Contains a SPIFFE ID, a private key and a chain of X.509 certificates.
/// </summary>
public class X509Svid : IDisposable
{
    private readonly X509PrivateKeyLease? _providerOwnedKeyLease;
    private bool _disposed;

    /// <summary>
    /// Creates X509 SVID.
    /// </summary>
    public X509Svid(SpiffeId id,
                    X509Certificate2Collection certificates,
                    string hint)
    {
        if (certificates == null || !certificates.Any())
        {
            throw new ArgumentException("Certificates collection must be non-empty");
        }

        if (!certificates[0].HasPrivateKey)
        {
            throw new ArgumentException("Leaf certificate must have a private key");
        }

        Id = id;
        Certificates = certificates;
        Hint = hint;
    }

    /// <summary>
    /// Creates an X.509-SVID whose private key remains owned by its provider.
    /// </summary>
    public X509Svid(SpiffeId id,
                    X509Certificate2Collection certificates,
                    string hint,
                    X509PrivateKeyLease providerOwnedKeyLease)
        : this(id, certificates, hint)
    {
        _providerOwnedKeyLease = providerOwnedKeyLease ?? throw new ArgumentNullException(nameof(providerOwnedKeyLease));
        if (!ReferenceEquals(certificates[0], providerOwnedKeyLease.Certificate))
        {
            throw new ArgumentException("Provider-owned key lease must reference the leaf certificate", nameof(providerOwnedKeyLease));
        }
    }

    /// <summary>
    /// Gets SVID SPIFFE id.
    /// </summary>
    public SpiffeId Id { get; }

    /// <summary>
    /// X.509 certificates of the X509-SVID.
    /// The leaf certificate is the X509-SVID certificate with a private key.
    /// Any remaining certificates (if any) chain the X509-SVID certificate back to
    /// a X.509 root for the trust domain.
    /// </summary>
    public X509Certificate2Collection Certificates { get; }

    /// <summary>
    /// Gets an operator-specified string used to provide guidance on how this
    /// identity should be used by a workload when more than one SVID is returned.
    /// </summary>
    public string Hint { get; }

    /// <summary>
    /// Disposes the SVID and cleans up any persisted private keys.
    /// </summary>
    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }

    /// <summary>
    /// Disposes the SVID and cleans up any persisted private keys.
    /// </summary>
    protected virtual void Dispose(bool disposing)
    {
        if (_disposed)
        {
            return;
        }

        if (disposing)
        {
            // Clean up persisted private keys on Windows
            if (_providerOwnedKeyLease is not null)
            {
                _providerOwnedKeyLease.Dispose();
            }
            else if (Certificates.Count > 0 && Certificates[0].HasPrivateKey)
            {
                Crypto.DeletePrivateKey(Certificates[0]);
            }

            // Dispose all certificates
            foreach (X509Certificate2 cert in Certificates.Skip(_providerOwnedKeyLease is null ? 0 : 1))
            {
                cert.Dispose();
            }
        }

        _disposed = true;
    }
}
