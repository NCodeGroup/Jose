// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Cose.Algorithms;
using NCode.Jose.Algorithms;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Cose.Messages;

/// <summary>
/// Resolves the key of a COSE layer from its <c>x5chain</c> header parameter: the end-entity certificate's key, once
/// the chain builds to the anchors of the caller's <see cref="X509ChainPolicy"/>.
/// </summary>
// See ADR-1654.
internal static class CoseCertificateResolver
{
    /// <summary>
    /// Resolves the key of a layer from its <c>x5chain</c> header parameter.
    /// </summary>
    /// <param name="layer">The layer.</param>
    /// <param name="binding">The algorithm of the layer.</param>
    /// <param name="policy">The caller's chain policy, which trusts only its own anchors.</param>
    /// <param name="now">The verification time unless <paramref name="policy"/> names one.</param>
    /// <param name="keyFactory">The factory that builds the key of the end-entity certificate.</param>
    /// <returns>The key of the end-entity certificate, or <c>null</c> when the layer carries no
    /// <c>x5chain</c>.</returns>
    /// <exception cref="CoseException">The <c>x5chain</c> is unprotected and no protected <c>x5t</c> names its
    /// end-entity certificate, a certificate is not DER, the <c>x5t</c> does not identify the end-entity certificate
    /// (<see cref="CoseFailureCodes.CertificateThumbprintMismatch"/>), the end-entity certificate is outside its
    /// validity period (<see cref="CoseFailureCodes.InvalidCertificate"/>), its key cannot be read or does not suit
    /// the algorithm, or the chain does not build to a trust anchor.</exception>
    public static SecretKey? Resolve(
        ParsedCoseLayer layer,
        CoseAlgorithmBinding binding,
        X509ChainPolicy policy,
        DateTimeOffset now,
        ISecretKeyFactory keyFactory
    )
    {
        var isProtected = true;
        if (!layer.Protected.TryGetValue(CoseHeaderLabels.X509Chain, out var chain))
        {
            isProtected = false;
            if (!layer.Unprotected.TryGetValue(CoseHeaderLabels.X509Chain, out chain))
                return null;
        }

        if (!isProtected && !layer.Protected.ContainsKey(CoseHeaderLabels.X509Thumbprint))
        {
            throw new CoseException(
                CoseFailureCodes.InvalidHeader,
                "The end-entity certificate is not protected: x5chain is unprotected and no protected x5t names it."
            );
        }

        var verificationTime = now;
        if (!policy.VerificationTimeIgnored)
        {
            var policyTime = policy.VerificationTime.ToUniversalTime();
            verificationTime = new DateTimeOffset(policyTime);
        }

        var encodedCertificates = CoseX509Headers.ReadChain(chain);
        var certificates = new List<X509Certificate2>(encodedCertificates.Count);
        try
        {
            foreach (var der in encodedCertificates)
            {
                var certificate = LoadCertificate(der);
                certificates.Add(certificate);
            }

            var leaf = certificates[0];
            EnsureThumbprint(layer, leaf);
            EnsureValidity(leaf, verificationTime);
            var key = CreateKey(leaf, binding, keyFactory);
            BuildChain(certificates, policy, verificationTime);
            return key;
        }
        finally
        {
            foreach (var certificate in certificates)
                certificate.Dispose();
        }
    }

    /// <summary>
    /// Loads one DER certificate of an <c>x5chain</c> header parameter.
    /// </summary>
    /// <param name="der">The DER certificate.</param>
    /// <returns>The certificate.</returns>
    /// <exception cref="CoseException">The bytes are not a DER certificate.</exception>
    private static X509Certificate2 LoadCertificate(ReadOnlyMemory<byte> der)
    {
        try
        {
            return X509CertificateLoader.LoadCertificate(der.Span);
        }
        catch (CryptographicException exception)
        {
            throw new CoseException(
                CoseFailureCodes.InvalidHeader,
                "A certificate of the x5chain parameter is not a DER certificate.",
                exception
            );
        }
    }

    /// <summary>
    /// Checks the <c>x5t</c> header parameter of the layer, when it has one, against the end-entity certificate.
    /// </summary>
    /// <param name="layer">The layer.</param>
    /// <param name="leaf">The end-entity certificate.</param>
    /// <exception cref="CoseException">The <c>x5t</c> does not identify the end-entity certificate.</exception>
    private static void EnsureThumbprint(ParsedCoseLayer layer, X509Certificate2 leaf)
    {
        if (
            !layer.Protected.TryGetValue(CoseHeaderLabels.X509Thumbprint, out var thumbprint)
            && !layer.Unprotected.TryGetValue(CoseHeaderLabels.X509Thumbprint, out thumbprint)
        )
            return;

        var der = leaf.RawDataMemory;
        if (!CoseX509Headers.MatchesThumbprint(thumbprint, der.Span))
        {
            throw new CoseException(
                CoseFailureCodes.CertificateThumbprintMismatch,
                "The x5t parameter does not identify the end-entity certificate."
            );
        }
    }

    /// <summary>
    /// Checks that the verification time is within the validity period of the end-entity certificate, with no clock
    /// skew.
    /// </summary>
    /// <param name="leaf">The end-entity certificate.</param>
    /// <param name="verificationTime">The time to check at.</param>
    /// <exception cref="CoseException">The end-entity certificate is outside its validity period.</exception>
    private static void EnsureValidity(X509Certificate2 leaf, DateTimeOffset verificationTime)
    {
        var time = verificationTime.UtcDateTime;
        // X509Certificate2 reports its validity in local time.
        var notBefore = leaf.NotBefore.ToUniversalTime();
        var notAfter = leaf.NotAfter.ToUniversalTime();
        if (time < notBefore || time > notAfter)
        {
            throw new CoseException(
                CoseFailureCodes.InvalidCertificate,
                "The end-entity certificate is outside its validity period."
            );
        }
    }

    /// <summary>
    /// Creates the key of the end-entity certificate and checks it against the algorithm of the layer.
    /// </summary>
    /// <param name="leaf">The end-entity certificate.</param>
    /// <param name="binding">The algorithm of the layer.</param>
    /// <param name="keyFactory">The factory that builds the key.</param>
    /// <returns>The key.</returns>
    /// <exception cref="CoseException">The key cannot be read or does not suit the algorithm.</exception>
    private static SecretKey CreateKey(
        X509Certificate2 leaf,
        CoseAlgorithmBinding binding,
        ISecretKeyFactory keyFactory
    )
    {
        var metadata = new KeyMetadata();
        SecretKey key;
        try
        {
            key = keyFactory.Create(metadata, leaf);
        }
        catch (Exception exception)
            when (exception is ArgumentException or CryptographicException or NotSupportedException)
        {
            throw new CoseException(
                CoseFailureCodes.CertificateKeyMismatch,
                "The key of the end-entity certificate cannot be read.",
                exception
            );
        }

        if (binding.JoseAlgorithm is not KeyedAlgorithm keyed || !keyed.IsKeyCompatible(key))
        {
            throw new CoseException(
                CoseFailureCodes.CertificateKeyMismatch,
                "The key of the end-entity certificate does not suit the algorithm."
            );
        }

        return key;
    }

    /// <summary>
    /// Builds the chain of the end-entity certificate with each copy of the caller's policy that
    /// <see cref="CreateChainPolicies"/> gives, in order.
    /// </summary>
    /// <param name="certificates">The certificates of the <c>x5chain</c> header parameter, the end-entity certificate
    /// first.</param>
    /// <param name="policy">The caller's chain policy, which the method leaves unchanged.</param>
    /// <param name="verificationTime">The time to build the chain at.</param>
    /// <exception cref="CoseException">The chain does not build to a trust anchor.</exception>
    private static void BuildChain(
        List<X509Certificate2> certificates,
        X509ChainPolicy policy,
        DateTimeOffset verificationTime
    )
    {
        var leaf = certificates[0];
        var chainPolicies = CreateChainPolicies(certificates, policy, verificationTime);
        foreach (var chainPolicy in chainPolicies)
        {
            if (!TryBuildChain(leaf, chainPolicy))
            {
                throw new CoseException(
                    CoseFailureCodes.UntrustedCertificate,
                    "The certificate chain does not build to a trust anchor."
                );
            }
        }
    }

    /// <summary>
    /// Creates the copies of the caller's policy that build the chain of the end-entity certificate, in the order they
    /// build it.
    /// </summary>
    /// <param name="certificates">The certificates of the <c>x5chain</c> header parameter, the end-entity certificate
    /// first.</param>
    /// <param name="policy">The caller's chain policy, which the method leaves unchanged.</param>
    /// <param name="verificationTime">The time to build the chain at.</param>
    /// <returns>The copies of the policy.</returns>
    internal static IReadOnlyList<X509ChainPolicy> CreateChainPolicies(
        List<X509Certificate2> certificates,
        X509ChainPolicy policy,
        DateTimeOffset verificationTime
    )
    {
        // The first build checks no revocation and neither downloads a certificate, so no certificate in the message
        // makes the build fetch an address before its chain has built to the caller's anchors (ADR-1654 decision 3).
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
    /// <param name="certificates">The certificates of the <c>x5chain</c> header parameter, the end-entity certificate
    /// first.</param>
    /// <param name="policy">The caller's chain policy, which the method leaves unchanged.</param>
    /// <param name="verificationTime">The time to build the chain at.</param>
    /// <returns>The copy.</returns>
    private static X509ChainPolicy CopyPolicy(
        List<X509Certificate2> certificates,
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
    /// <returns><c>true</c> when the chain builds to a trust anchor; otherwise, <c>false</c>.</returns>
    private static bool TryBuildChain(X509Certificate2 leaf, X509ChainPolicy chainPolicy)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy = chainPolicy;
        try
        {
            return chain.Build(leaf);
        }
        catch (CryptographicException)
        {
            // Reported as an untrusted chain.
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
