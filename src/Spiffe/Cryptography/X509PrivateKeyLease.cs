using System.Security.Cryptography.X509Certificates;

namespace Spiffe.Cryptography;

/// <summary>
/// Owns client handles for a provider-owned private key without owning key deletion.
/// </summary>
public sealed class X509PrivateKeyLease : IDisposable
{
    private readonly IDisposable? _keyHandle;
    private bool _disposed;

    /// <summary>
    /// Creates a provider-owned key lease.
    /// </summary>
    public X509PrivateKeyLease(X509Certificate2 certificate, IDisposable? keyHandle = null)
    {
        Certificate = certificate ?? throw new ArgumentNullException(nameof(certificate));
        if (!certificate.HasPrivateKey)
        {
            throw new ArgumentException("Certificate must have a provider-backed private key", nameof(certificate));
        }

        _keyHandle = keyHandle;
    }

    /// <summary>
    /// Gets the certificate associated with the provider-owned key.
    /// </summary>
    public X509Certificate2 Certificate { get; }

    /// <summary>
    /// Closes client handles without deleting the provider-owned key.
    /// </summary>
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        Certificate.Dispose();
        _keyHandle?.Dispose();
        _disposed = true;
    }
}
