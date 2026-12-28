// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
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

        if (key is not AsymmetricSecretKey { HasCertificate: true } asymmetricKey)
            throw new ArgumentException(
                "Certificate header parameters need a signing key that carries its certificate.",
                parameterName
            );

        if (
            protectedHeaders.ContainsKey(CoseHeaderLabels.X509Chain)
            || protectedHeaders.ContainsKey(CoseHeaderLabels.X509Thumbprint)
            || unprotectedHeaders.ContainsKey(CoseHeaderLabels.X509Chain)
            || unprotectedHeaders.ContainsKey(CoseHeaderLabels.X509Thumbprint)
        )
            throw new ArgumentException(
                "The library writes the x5chain and x5t header parameters when certificate headers are asked for.",
                parameterName
            );

        var chain = asymmetricKey.CertificateChainRawData;
        switch (certificateHeaders)
        {
            case CoseCertificateHeaders.ProtectedChain:
                protectedHeaders[CoseHeaderLabels.X509Chain] = CoseX509Headers.CreateChain(chain);
                break;

            case CoseCertificateHeaders.UnprotectedChain:
                unprotectedHeaders[CoseHeaderLabels.X509Chain] = CoseX509Headers.CreateChain(chain);
                protectedHeaders[CoseHeaderLabels.X509Thumbprint] = CreateThumbprint(asymmetricKey);
                break;

            case CoseCertificateHeaders.Thumbprint:
                protectedHeaders[CoseHeaderLabels.X509Thumbprint] = CreateThumbprint(asymmetricKey);
                break;

            default:
                throw new ArgumentException(
                    "The certificate header parameters are not a defined value.",
                    parameterName
                );
        }
    }

    /// <summary>
    /// Writes the SHA-256 <c>x5t</c> parameter value of a key's certificate, hashed without exporting the certificate.
    /// </summary>
    /// <param name="key">The signing key, which carries a certificate.</param>
    /// <returns>An array of the SHA-256 identifier and the hash of the key's certificate.</returns>
    private static CoseValue CreateThumbprint(AsymmetricSecretKey key)
    {
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        var hashed = key.TryComputeCertificateHash(HashAlgorithmName.SHA256, hash, out _);
        if (!hashed)
            throw new InvalidOperationException("The certificate hash could not be computed.");
        return CoseX509Headers.CreateThumbprintFromHash(hash);
    }

    /// <summary>
    /// Refuses certificate header parameters on a message that cannot carry them.
    /// </summary>
    /// <param name="parameters">The encoding parameters.</param>
    /// <exception cref="ArgumentException">The encoding parameters ask for certificate headers.</exception>
    private static void EnsureNoCertificateHeaders(CoseEncodingParameters parameters)
    {
        if (parameters.CertificateHeaders != CoseCertificateHeaders.None)
            throw new ArgumentException(
                "Only a COSE_Sign1 message or a COSE_Sign signer carries certificate header parameters.",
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
    ) =>
        SelectSignatureKeys(
            layer,
            binding,
            parameters.CertificateChainPolicy,
            parameters.Keys,
            parameters.ClockSkew
        );

    /// <summary>
    /// Selects the keys that may verify a signature layer: the key of its end-entity certificate when there is a
    /// certificate chain policy and the layer carries an <c>x5chain</c> parameter, otherwise the given keys.
    /// </summary>
    /// <param name="layer">The signature layer.</param>
    /// <param name="binding">The layer's signature algorithm.</param>
    /// <param name="chainPolicy">The policy that builds the layer's certificate chain, or <c>null</c>.</param>
    /// <param name="keys">The keys the verifier trusts.</param>
    /// <param name="clockSkew">The tolerance for the expiry of a key.</param>
    /// <returns>The candidate keys.</returns>
    /// <exception cref="CoseException">The layer's certificate chain fails.</exception>
    private List<SecretKey> SelectSignatureKeys(
        ParsedCoseLayer layer,
        CoseAlgorithmBinding binding,
        X509ChainPolicy? chainPolicy,
        IReadOnlyCollection<SecretKey> keys,
        TimeSpan clockSkew
    )
    {
        if (chainPolicy is { } policy)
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

            var namedKeys = SelectThumbprintKeys(layer, keys);
            return SelectKeys(layer, binding, namedKeys, SecretKeyUses.Signature, clockSkew);
        }

        return SelectKeys(layer, binding, keys, SecretKeyUses.Signature, clockSkew);
    }

    /// <summary>
    /// Narrows the caller's keys to those whose certificate the <c>x5t</c> header parameter of a layer names, when the
    /// layer carries an <c>x5t</c> but neither an <c>x5chain</c> nor an <c>x5bag</c>.
    /// </summary>
    /// <param name="layer">The signature layer, whose certificates supplied no key.</param>
    /// <param name="keys">The keys the verifier trusts.</param>
    /// <returns>The keys whose certificate the <c>x5t</c> names, or <paramref name="keys"/> when the layer carries no
    /// <c>x5t</c>.</returns>
    /// <exception cref="CoseException">The <c>x5t</c> names the certificate of none of the keys.</exception>
    // The keys are the caller's own, so no chain is built for them. See ADR-1729 decision 6.
    private static IEnumerable<SecretKey> SelectThumbprintKeys(
        ParsedCoseLayer layer,
        IReadOnlyCollection<SecretKey> keys
    )
    {
        if (
            !layer.Protected.TryGetValue(CoseHeaderLabels.X509Thumbprint, out var thumbprint)
            && !layer.Unprotected.TryGetValue(CoseHeaderLabels.X509Thumbprint, out thumbprint)
        )
            return keys;

        var namedKeys = new List<SecretKey>();
        foreach (var key in keys)
        {
            if (key is not AsymmetricSecretKey { CertificateRawData: { } certificate })
                continue;

            if (CoseX509Headers.MatchesThumbprint(thumbprint, certificate.Span))
                namedKeys.Add(key);
        }

        if (namedKeys.Count == 0)
            throw new CoseException(
                CoseFailureCodes.CertificateThumbprintMismatch,
                "The x5t parameter names the certificate of none of the caller's keys."
            );

        return namedKeys;
    }
}
