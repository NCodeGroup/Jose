// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Cose.Algorithms;
using NCode.Jose.Algorithms;
using NCode.Jose.Certificates;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Cose.Messages;

/// <summary>
/// Resolves the key of a COSE layer from its X.509 certificate header parameters: the end-entity certificate's key,
/// once the chain builds to the anchors of the caller's <see cref="X509ChainPolicy"/>. The end-entity certificate is
/// the first of an <c>x5chain</c>, or the certificate of an <c>x5bag</c> that the <c>x5t</c> names.
/// </summary>
// See ADR-1654 and ADR-1730.
internal static class CoseCertificateResolver
{
    /// <summary>
    /// Resolves the key of a layer from its <c>x5chain</c>, or its <c>x5bag</c> and <c>x5t</c>, header parameters.
    /// </summary>
    /// <param name="layer">The layer.</param>
    /// <param name="binding">The algorithm of the layer.</param>
    /// <param name="policy">The caller's chain policy, which trusts only its own anchors.</param>
    /// <param name="now">The verification time unless <paramref name="policy"/> names one.</param>
    /// <param name="keyFactory">The factory that builds the key of the end-entity certificate.</param>
    /// <returns>The key of the end-entity certificate, or <c>null</c> when the layer carries neither an
    /// <c>x5chain</c> nor an <c>x5bag</c> with an <c>x5t</c>.</returns>
    /// <exception cref="CoseException">The end-entity certificate is not integrity protected, a certificate is not
    /// DER, the <c>x5t</c> does not identify the end-entity certificate
    /// (<see cref="CoseFailureCodes.CertificateThumbprintMismatch"/>), the end-entity certificate is outside its
    /// validity period (<see cref="CoseFailureCodes.InvalidCertificate"/>), its key cannot be read, does not suit the
    /// algorithm or its key usage does not allow signing (<see cref="CoseFailureCodes.CertificateKeyMismatch"/>), or
    /// the chain does not build to a trust anchor.</exception>
    public static SecretKey? Resolve(
        ParsedCoseLayer layer,
        CoseAlgorithmBinding binding,
        X509ChainPolicy policy,
        DateTimeOffset now,
        ISecretKeyFactory keyFactory
    )
    {
        var chainParameter = CoseX509Headers.FindParameter(layer, CoseHeaderLabels.X509Chain);
        var bagParameter = CoseX509Headers.FindParameter(layer, CoseHeaderLabels.X509Bag);
        var thumbprintParameter = CoseX509Headers.FindParameter(
            layer,
            CoseHeaderLabels.X509Thumbprint
        );
        var chain = chainParameter.Value;
        var bag = bagParameter.Value;
        var thumbprint = thumbprintParameter.Value;

        // An x5bag without an x5t names no end-entity certificate, so it supplies no key. See ADR-1730.
        if (chain is null && (bag is null || thumbprint is null))
            return null;

        EnsureProtected(chainParameter, bagParameter, thumbprintParameter);

        var verificationTime = now;
        if (!policy.VerificationTimeIgnored)
        {
            var policyTime = policy.VerificationTime.ToUniversalTime();
            verificationTime = new DateTimeOffset(policyTime);
        }

        var certificates = new List<X509Certificate2>();
        try
        {
            if (chain is not null)
                LoadCertificates(chain, "x5chain", certificates);

            // The bag's certificates are untrusted input that only helps the chain build. See ADR-1730.
            if (bag is not null)
                LoadCertificates(bag, "x5bag", certificates);

            if (chain is null && thumbprint is not null)
                MoveNamedCertificateFirst(thumbprint, certificates);

            var leaf = certificates[0];
            EnsureThumbprint(layer, leaf);
            EnsureValidity(leaf, verificationTime);
            EnsureKeyUsage(leaf);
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
    /// Checks that the end-entity certificate is integrity protected, as RFC 9360 §2 requires: its <c>x5chain</c>, or
    /// the <c>x5bag</c> that holds it, is protected, or a protected <c>x5t</c> names it.
    /// </summary>
    /// <param name="chain">The <c>x5chain</c> parameter, whose value is <c>null</c> when the layer has none.</param>
    /// <param name="bag">The <c>x5bag</c> parameter.</param>
    /// <param name="thumbprint">The <c>x5t</c> parameter.</param>
    /// <exception cref="CoseException">The end-entity certificate is not integrity protected.</exception>
    private static void EnsureProtected(
        CoseX509Headers.Located chain,
        CoseX509Headers.Located bag,
        CoseX509Headers.Located thumbprint
    )
    {
        if (thumbprint.IsProtected)
            return;

        if (chain.Value is not null && !chain.IsProtected)
        {
            throw new CoseException(
                CoseFailureCodes.InvalidHeader,
                "The end-entity certificate is not protected: x5chain is unprotected and no protected x5t names it."
            );
        }

        if (chain.Value is null && !bag.IsProtected)
        {
            throw new CoseException(
                CoseFailureCodes.InvalidHeader,
                "The end-entity certificate is not protected: x5bag and x5t are both unprotected."
            );
        }
    }

    /// <summary>
    /// Loads the DER certificates of an <c>x5chain</c> or <c>x5bag</c>, in order, into a list that owns them.
    /// </summary>
    /// <param name="value">The parameter's value, already checked to have the shape of an <c>x5chain</c>.</param>
    /// <param name="name">The name of the parameter, for the failure message.</param>
    /// <param name="certificates">The list the loaded certificates are added to, which the caller disposes.</param>
    /// <exception cref="CoseException">A certificate is not DER.</exception>
    private static void LoadCertificates(
        CoseValue value,
        string name,
        List<X509Certificate2> certificates
    )
    {
        var encodedCertificates = CoseX509Headers.ReadChain(value);
        foreach (var der in encodedCertificates)
        {
            var certificate = LoadCertificate(der, name);
            certificates.Add(certificate);
        }
    }

    /// <summary>
    /// Moves the <c>x5bag</c>'s certificate the <c>x5t</c> names to the front, where the end-entity certificate goes.
    /// </summary>
    /// <param name="thumbprint">The <c>x5t</c> value.</param>
    /// <param name="certificates">The bag's certificates, reordered in place.</param>
    /// <exception cref="CoseException">The <c>x5t</c> names none of the certificates
    /// (<see cref="CoseFailureCodes.CertificateThumbprintMismatch"/>).</exception>
    private static void MoveNamedCertificateFirst(
        CoseValue thumbprint,
        List<X509Certificate2> certificates
    )
    {
        for (var index = 0; index < certificates.Count; index++)
        {
            var certificate = certificates[index];
            var der = certificate.RawDataMemory;
            if (!CoseX509Headers.MatchesThumbprint(thumbprint, der.Span))
                continue;

            certificates.RemoveAt(index);
            certificates.Insert(0, certificate);
            return;
        }

        throw new CoseException(
            CoseFailureCodes.CertificateThumbprintMismatch,
            "The x5t parameter names no certificate of the x5bag parameter."
        );
    }

    /// <summary>
    /// Loads one DER certificate of an <c>x5chain</c> or <c>x5bag</c> header parameter.
    /// </summary>
    /// <param name="der">The DER certificate.</param>
    /// <param name="name">The name of the parameter, for the failure message.</param>
    /// <returns>The certificate.</returns>
    /// <exception cref="CoseException">The bytes are not a DER certificate.</exception>
    private static X509Certificate2 LoadCertificate(ReadOnlyMemory<byte> der, string name)
    {
        try
        {
            return X509CertificateLoader.LoadCertificate(der.Span);
        }
        catch (CryptographicException exception)
        {
            throw new CoseException(
                CoseFailureCodes.InvalidHeader,
                $"A certificate of the {name} parameter is not a DER certificate.",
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
        var thumbprint = CoseX509Headers
            .FindParameter(layer, CoseHeaderLabels.X509Thumbprint)
            .Value;
        if (thumbprint is null)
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
    /// Checks that the key usage extension of the end-entity certificate, when it has one, allows digital signatures,
    /// as RFC 5280 §4.2.1.3 asks of a key that verifies a signature on anything but a certificate or a CRL.
    /// </summary>
    /// <param name="leaf">The end-entity certificate.</param>
    /// <exception cref="CoseException">The key usage does not allow digital signatures.</exception>
    // A certificate without the extension restricts no use; the extended key usage is the policy's ApplicationPolicy.
    // See ADR-1730.
    private static void EnsureKeyUsage(X509Certificate2 leaf)
    {
        foreach (var extension in leaf.Extensions)
        {
            if (extension is not X509KeyUsageExtension keyUsage)
                continue;

            if ((keyUsage.KeyUsages & X509KeyUsageFlags.DigitalSignature) == 0)
            {
                throw new CoseException(
                    CoseFailureCodes.CertificateKeyMismatch,
                    "The key usage of the end-entity certificate does not allow digital signatures."
                );
            }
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
        if (!X509LeafKey.TryCreate(keyFactory, leaf, out var key, out var exception))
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
    /// Builds the chain of the end-entity certificate to the anchors of the caller's policy.
    /// </summary>
    /// <param name="certificates">The certificates of the <c>x5chain</c> and <c>x5bag</c> header parameters, the
    /// end-entity certificate first.</param>
    /// <param name="policy">The caller's chain policy, which the method leaves unchanged.</param>
    /// <param name="verificationTime">The time to build the chain at.</param>
    /// <exception cref="CoseException">The chain does not build to a trust anchor.</exception>
    // The JWT x5c resolver builds its chains through the same type. See ADR-1668.
    private static void BuildChain(
        List<X509Certificate2> certificates,
        X509ChainPolicy policy,
        DateTimeOffset verificationTime
    )
    {
        var built = X509AnchoredChain.TryBuild(
            certificates,
            policy,
            verificationTime,
            CancellationToken.None
        );
        if (!built)
        {
            throw new CoseException(
                CoseFailureCodes.UntrustedCertificate,
                "The certificate chain does not build to a trust anchor."
            );
        }
    }
}
