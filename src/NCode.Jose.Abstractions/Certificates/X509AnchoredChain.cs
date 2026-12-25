// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using JetBrains.Annotations;

namespace NCode.Jose.Certificates;

/// <summary>
/// Builds the chain of an end-entity certificate that a sender supplied, such as in a JOSE <c>x5c</c> or a COSE
/// <c>x5chain</c> header parameter, to the trust anchors of the caller's <see cref="X509ChainPolicy"/> alone. Every
/// build works from the one copy of the policy that its rule checked, never downloads a certificate, and checks no
/// revocation until the chain has built to an anchor, so no certificate the sender supplied makes the build fetch an
/// address the anchors don't vouch for.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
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
    /// Builds the chain of the end-entity certificate to the anchors of the policy: first with no revocation check,
    /// then, when the policy's <see cref="X509ChainPolicy.RevocationMode"/> asks for one, with the policy's revocation
    /// checking. No build downloads a certificate.
    /// </summary>
    /// <param name="certificates">The certificates the sender supplied, the end-entity certificate first; the others
    /// may serve as intermediates, never as anchors. The caller owns and disposes them.</param>
    /// <param name="policy">The caller's policy, which <see cref="ThrowIfUnsafe"/> accepts; the method copies it once,
    /// checks that copy and builds only from it, and leaves the policy unchanged.</param>
    /// <param name="verificationTime">The time the chain is built at, whatever the policy's own
    /// <see cref="X509ChainPolicy.VerificationTime"/>.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests, observed before each build; a
    /// build that has started runs to its end.</param>
    /// <returns><see langword="true"/> when every build reaches an anchor of the policy; otherwise,
    /// <see langword="false"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="certificates"/> or <paramref name="policy"/> is
    /// <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="certificates"/> is empty or holds a
    /// <see langword="null"/> certificate, or <paramref name="policy"/> breaks the rule of
    /// <see cref="ThrowIfUnsafe"/>.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> is canceled before a build
    /// starts.</exception>
    public static bool TryBuild(
        IReadOnlyList<X509Certificate2> certificates,
        X509ChainPolicy policy,
        DateTimeOffset verificationTime,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(certificates);
        ArgumentNullException.ThrowIfNull(policy);

        if (certificates.Count == 0)
            throw new ArgumentException(
                "At least one certificate, the end-entity certificate, must be given.",
                nameof(certificates)
            );

        foreach (var certificate in certificates)
        {
            if (certificate is null)
                throw new ArgumentException("A certificate is null.", nameof(certificates));
        }

        // The build uses the copy the rule checked, so a change the caller makes to its policy meanwhile changes
        // nothing the build trusts. See ADR-1683.
        var checkedPolicy = policy.Clone();
        ThrowIfUnsafe(checkedPolicy, nameof(policy));

        var leaf = certificates[0];
        var chainPolicies = CreateChainPolicies(certificates, checkedPolicy, verificationTime);
        foreach (var chainPolicy in chainPolicies)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!TryBuildOnce(leaf, chainPolicy))
                return false;
        }

        return true;
    }

    /// <summary>
    /// Creates the copies of the caller's policy that build the chain of the end-entity certificate, in the order they
    /// build it: with no revocation check, then, when the policy asks for one, with the policy's revocation checking.
    /// </summary>
    /// <param name="certificates">The certificates the sender supplied, the end-entity certificate first.</param>
    /// <param name="policy">The checked copy of the caller's policy, which the method leaves unchanged.</param>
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

    /// <summary>
    /// Builds the chain of the end-entity certificate with one copy of the caller's policy.
    /// </summary>
    /// <param name="leaf">The end-entity certificate.</param>
    /// <param name="chainPolicy">The copy of the policy to build with.</param>
    /// <returns><see langword="true"/> when the chain builds to a trust anchor; otherwise,
    /// <see langword="false"/>.</returns>
    private static bool TryBuildOnce(X509Certificate2 leaf, X509ChainPolicy chainPolicy)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy = chainPolicy;
        try
        {
            return chain.Build(leaf);
        }
        catch (CryptographicException)
        {
            // Reported as a chain that does not build.
            return false;
        }
        finally
        {
            // The chain's elements are new instances, never the caller's certificates.
            foreach (var element in chain.ChainElements)
                element.Certificate.Dispose();
        }
    }
}
