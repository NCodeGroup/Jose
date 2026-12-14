// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography.X509Certificates;
using JetBrains.Annotations;

namespace NCode.Cose;

/// <summary>
/// Holds the rule that an <see cref="X509ChainPolicy"/> which builds the chain of an <c>x5chain</c> header parameter
/// obeys, so that every <see cref="ICoseSerializer"/>, and every validator that hands such a policy to one, applies the
/// same rule: the policy trusts only the anchors it names and keeps the checks of the chain.
/// </summary>
// See ADR-1654 decision 3 and ADR-1557 decision 1.
[PublicAPI]
public static class CoseCertificateChainPolicy
{
    /// <summary>
    /// The verification flags that let a chain build that the caller's anchors and the certificates' own validity would
    /// refuse.
    /// </summary>
    private const X509VerificationFlags WeakeningFlags =
        X509VerificationFlags.AllowUnknownCertificateAuthority
        | X509VerificationFlags.IgnoreInvalidBasicConstraints
        | X509VerificationFlags.IgnoreNotTimeValid
        | X509VerificationFlags.IgnoreInvalidPolicy;

    /// <summary>
    /// Throws when a certificate chain policy would trust anything but the anchors it names, or weakens the checks of
    /// the chain; does nothing when there is no policy.
    /// </summary>
    /// <param name="policy">The policy, or <see langword="null"/> when a certificate supplies no key.</param>
    /// <param name="paramName">The name of the parameter that carries the policy, which the exception names.</param>
    /// <exception cref="ArgumentException">
    /// The policy's <see cref="X509ChainPolicy.TrustMode"/> is not <see cref="X509ChainTrustMode.CustomRootTrust"/>,
    /// its <see cref="X509ChainPolicy.CustomTrustStore"/> holds no anchor, or its
    /// <see cref="X509ChainPolicy.VerificationFlags"/> contain
    /// <see cref="X509VerificationFlags.AllowUnknownCertificateAuthority"/>,
    /// <see cref="X509VerificationFlags.IgnoreInvalidBasicConstraints"/>,
    /// <see cref="X509VerificationFlags.IgnoreNotTimeValid"/> or
    /// <see cref="X509VerificationFlags.IgnoreInvalidPolicy"/>.
    /// </exception>
    public static void ThrowIfUnsafe(X509ChainPolicy? policy, string paramName)
    {
        if (
            policy is null
            || (
                policy.TrustMode == X509ChainTrustMode.CustomRootTrust
                && policy.CustomTrustStore.Count > 0
                && (policy.VerificationFlags & WeakeningFlags) == X509VerificationFlags.NoFlag
            )
        )
            return;

        throw new ArgumentException(
            "The certificate chain policy must trust only its own trust anchors, name at least one, and not allow "
                + "AllowUnknownCertificateAuthority, IgnoreInvalidBasicConstraints, IgnoreNotTimeValid or "
                + "IgnoreInvalidPolicy.",
            paramName
        );
    }
}
