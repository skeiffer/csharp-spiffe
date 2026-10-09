using Spiffe.Bundle.X509;
using Spiffe.Id;
using Spiffe.Svid.X509;

namespace Spiffe.WorkloadApi;

/// <summary>
/// Rotation-aware X.509 source for provider-owned opaque keys.
/// </summary>
public sealed class KeyBackedX509Source : Source, IX509Source
{
    private X509Svid? _svid;
    private X509BundleSet? _bundles;
    private ulong _generation;

    /// <summary>
    /// Gets the active provider key generation.
    /// </summary>
    public ulong Generation => ReadLocked(() => _generation);

    /// <summary>
    /// Atomically activates a newer certificate/key generation.
    /// </summary>
    public void Apply(X509Svid svid, X509BundleSet bundles, ulong generation)
    {
        ArgumentNullException.ThrowIfNull(svid);
        ArgumentNullException.ThrowIfNull(bundles);
        X509Svid? previous = null;
        WriteLocked(() =>
        {
            if (_svid is not null && generation <= _generation)
            {
                throw new InvalidOperationException("Key-backed SVID generation must increase");
            }

            previous = _svid;
            _svid = svid;
            _bundles = bundles;
            _generation = generation;
        });
        previous?.Dispose();
        Initialized();
    }

    /// <inheritdoc />
    public X509Svid GetX509Svid() => ReadLocked(() => _svid!);

    /// <inheritdoc />
    public X509Bundle GetX509Bundle(TrustDomain trustDomain) =>
        ReadLocked(() => _bundles!.GetX509Bundle(trustDomain));

    /// <inheritdoc />
    protected override void Dispose(bool disposing)
    {
        if (disposing && !IsDisposed)
        {
            WriteLocked(() =>
            {
                _svid?.Dispose();
                _svid = null;
                _bundles = null;
            });
        }

        base.Dispose(disposing);
    }
}
