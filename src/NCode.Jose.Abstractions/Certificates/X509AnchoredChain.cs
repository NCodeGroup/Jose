// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography.X509Certificates;
using JetBrains.Annotations;

namespace NCode.Jose.Certificates;

/// <summary>
/// Builds the chain of an end-entity certificate that a sender supplied, such as in a JOSE <c>x5c</c> or a COSE
/// <c>x5chain</c> header parameter, to the trust anchors of the caller's <see cref="X509ChainPolicy"/> alone. Every
/// build works on a copy of the policy, never downloads a certificate, and checks no revocation until the chain has
/// built to an anchor, so no certificate the sender supplied makes the build fetch an address the anchors don't vouch
/// for.
/// </summary>
// One implementation serves the COSE x5chain and the JWT x5c resolvers, so the two can't drift. See ADR-1668,
// ADR-1654 decision 3 and ADR-1652 decision 3.
[PublicAPI]
public static class X509AnchoredChain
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

    /// <summary>
    /// Creates the copies of the caller's policy that build the chain of the end-entity certificate, in the order they
    /// build it: with no revocation check, then, when the policy asks for one, with the policy's revocation checking.
    /// </summary>
    /// <param name="certificates">The certificates the sender supplied, the end-entity certificate first.</param>
    /// <param name="policy">The caller's policy, which the method leaves unchanged.</param>
    /// <param name="verificationTime">The time to build the chain at.</param>
    /// <returns>The copies of the policy.</returns>
    internal static IReadOnlyList<X509ChainPolicy> CreateChainPolicies(
        IReadOnlyList<X509Certificate2> certificates,
        X509ChainPolicy policy,
        DateTimeOffset verificationTime
    )
    {
        // The first build checks no revocation and neither downloads a certificate, so no certificate the sender
        // supplied makes the build fetch an address before its chain has built to the caller's anchors. See
        // ADR-1654 decision 3 and ADR-1652 decision 3.
        var offline = CopyPolicy(certificates, policy, verificationTime);
        offline.RevocationMode = X509RevocationMode.NoCheck;
        if (policy.RevocationMode == X509RevocationMode.NoCheck)
            return [offline];

        var revocation = CopyPolicy(certificates, policy, verificationTime);
        return [offline, revocation];
    }

    /// <summary>
    /// Copies the caller's policy for one build of the chain.
    /// </summary>
    /// <param name="certificates">The certificates the sender supplied, the end-entity certificate first.</param>
    /// <param name="policy">The caller's policy, which the method leaves unchanged.</param>
    /// <param name="verificationTime">The time to build the chain at.</param>
    /// <returns>The copy, with the certificates after the first in its extra store.</returns>
    private static X509ChainPolicy CopyPolicy(
        IReadOnlyList<X509Certificate2> certificates,
        X509ChainPolicy policy,
        DateTimeOffset verificationTime
    )
    {
        var chainPolicy = policy.Clone();
        chainPolicy.VerificationTime = verificationTime.UtcDateTime;
        chainPolicy.VerificationTimeIgnored = false;
        chainPolicy.DisableCertificateDownloads = true;
        for (var index = 1; index < certificates.Count; index++)
            chainPolicy.ExtraStore.Add(certificates[index]);

        return chainPolicy;
    }
}
