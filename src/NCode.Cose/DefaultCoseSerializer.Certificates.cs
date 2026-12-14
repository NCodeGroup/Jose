// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography.X509Certificates;
using NCode.Cose.Algorithms;
using NCode.Cose.Messages;
using NCode.Secrets;
using NCode.Secrets.Keys;

namespace NCode.Cose;

// The X.509 certificate header parameters of RFC 9360; see ADR-1654.
internal partial class DefaultCoseSerializer
{
    /// <summary>
    /// Writes the <c>x5chain</c> and <c>x5t</c> header parameters that a signer asks for from its key's certificate and
    /// the certificates of its issuers.
    /// </summary>
    /// <param name="protectedHeaders">The protected header parameters being built.</param>
    /// <param name="unprotectedHeaders">The unprotected header parameters being built.</param>
    /// <param name="key">The signing key.</param>
    /// <param name="certificateHeaders">The certificate header parameters to write.</param>
    /// <param name="parameterName">The name of the argument that carries <paramref name="certificateHeaders"/>.</param>
    /// <exception cref="ArgumentException">
    /// The key carries no certificate, a caller's header parameter already holds <c>x5chain</c> or <c>x5t</c>, or
    /// <paramref name="certificateHeaders"/> is not a defined value.
    /// </exception>
    private static void AddCertificateHeaders(
        Dictionary<CoseLabel, CoseValue> protectedHeaders,
        Dictionary<CoseLabel, CoseValue> unprotectedHeaders,
        SecretKey key,
        CoseCertificateHeaders certificateHeaders,
        string parameterName
    )
    {
        if (certificateHeaders == CoseCertificateHeaders.None)
            return;

        if (key is not AsymmetricSecretKey { CertificateRawData: { } certificate } asymmetricKey)
            throw new ArgumentException(
                "Certificate header parameters need a signing key that carries its certificate.",
                parameterName
            );

        if (
            protectedHeaders.ContainsKey(CoseHeaderLabels.X509Chain)
            || protectedHeaders.ContainsKey(CoseHeaderLabels.X509ThumbprintSha256)
            || unprotectedHeaders.ContainsKey(CoseHeaderLabels.X509Chain)
            || unprotectedHeaders.ContainsKey(CoseHeaderLabels.X509ThumbprintSha256)
        )
            throw new ArgumentException(
                "The library writes the x5chain and x5t header parameters when certificate headers are asked for.",
                parameterName
            );

        List<ReadOnlyMemory<byte>> chain =
        [
            certificate,
            .. asymmetricKey.IssuerCertificatesRawData,
        ];
        switch (certificateHeaders)
        {
            case CoseCertificateHeaders.ProtectedChain:
                protectedHeaders[CoseHeaderLabels.X509Chain] = CoseX509Headers.CreateChain(chain);
                break;

            case CoseCertificateHeaders.UnprotectedChain:
                unprotectedHeaders[CoseHeaderLabels.X509Chain] = CoseX509Headers.CreateChain(chain);
                protectedHeaders[CoseHeaderLabels.X509ThumbprintSha256] =
                    CoseX509Headers.CreateThumbprint(certificate.Span);
                break;

            case CoseCertificateHeaders.Thumbprint:
                protectedHeaders[CoseHeaderLabels.X509ThumbprintSha256] =
                    CoseX509Headers.CreateThumbprint(certificate.Span);
                break;

            default:
                throw new ArgumentException(
                    "The certificate header parameters are not a defined value.",
                    parameterName
                );
        }
    }

    /// <summary>
    /// Refuses certificate header parameters on a message that cannot carry them.
    /// </summary>
    /// <param name="options">The encoding options.</param>
    /// <exception cref="ArgumentException">The options ask for certificate header parameters.</exception>
    private static void EnsureNoCertificateHeaders(CoseEncodingOptions options)
    {
        if (options.CertificateHeaders != CoseCertificateHeaders.None)
            throw new ArgumentException(
                "Only a COSE_Sign1 message or a COSE_Sign signer carries certificate header parameters.",
                nameof(options)
            );
    }

    // The other copy of this check is DefaultCwtValidator.CheckParameters in the package NCode.Cwt.
    // A change to one copy is made to both.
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
    /// Refuses a certificate chain policy that would trust anything but the anchors the caller names, or that
    /// weakens the checks of the chain.
    /// </summary>
    /// <param name="parameters">What the verifier accepts.</param>
    /// <exception cref="ArgumentException">
    /// The policy does not use custom root trust, its custom trust store holds no anchor, or its verification flags
    /// allow an unknown certificate authority or ignore invalid basic constraints, a time that isn't valid or an
    /// invalid policy.
    /// </exception>
    private static void CheckCertificateChainPolicy(CoseVerificationParameters parameters)
    {
        if (
            parameters.CertificateChainPolicy is { } policy
            && (
                policy.TrustMode != X509ChainTrustMode.CustomRootTrust
                || policy.CustomTrustStore.Count == 0
                || (policy.VerificationFlags & WeakeningFlags) != X509VerificationFlags.NoFlag
            )
        )
            throw new ArgumentException(
                "The certificate chain policy must trust only its own trust anchors, name at least one, and not allow "
                    + "AllowUnknownCertificateAuthority, IgnoreInvalidBasicConstraints, IgnoreNotTimeValid or "
                    + "IgnoreInvalidPolicy.",
                nameof(parameters)
            );
    }

    /// <summary>
    /// Selects the keys that may verify a signature layer: the key of its end-entity certificate when the verifier has
    /// a certificate chain policy and the layer carries an <c>x5chain</c> parameter, otherwise the caller's keys.
    /// </summary>
    /// <param name="layer">The signature layer.</param>
    /// <param name="binding">The layer's signature algorithm.</param>
    /// <param name="parameters">What the verifier accepts.</param>
    /// <returns>The candidate keys.</returns>
    /// <exception cref="CoseException">The layer's certificate chain fails.</exception>
    private List<SecretKey> SelectSignatureKeys(
        ParsedCoseLayer layer,
        CoseAlgorithmBinding binding,
        CoseVerificationParameters parameters
    )
    {
        if (parameters.CertificateChainPolicy is { } policy)
        {
            var now = TimeProvider.GetUtcNow();
            var certificateKey = CoseCertificateResolver.Resolve(
                layer,
                binding,
                policy,
                now,
                SecretKeyFactory
            );
            if (certificateKey is not null)
                return [certificateKey];
        }

        return SelectKeys(layer, binding, parameters, SecretKeyUses.Signature);
    }
}
