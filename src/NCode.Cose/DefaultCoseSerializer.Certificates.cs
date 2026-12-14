// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose.Messages;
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
}
