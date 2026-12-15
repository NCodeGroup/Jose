// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Validation;

/// <summary>
/// A test certificate authority made in memory, so no private key is checked in: a root, an intermediate the root
/// issues, and end-entity certificates the intermediate issues, each valid around <see cref="ValidationContexts.UtcNow"/>
/// and each end-entity certificate naming <see cref="IssuerUri"/> as its URI Subject Alternative Name.
/// </summary>
// See ADR-1677 decision 4.
public sealed class X509ChainTestCertificates : IDisposable
{
    /// <summary>
    /// The URI Subject Alternative Name of <see cref="Leaf"/> and <see cref="ExpiredLeaf"/>, which a token's
    /// <c>iss</c> claim names.
    /// </summary>
    public const string IssuerUri = "https://issuer.example/vc";

    /// <summary>
    /// Initializes a new instance of the <see cref="X509ChainTestCertificates"/> class.
    /// </summary>
    public X509ChainTestCertificates()
    {
        var start = ValidationContexts.UtcNow;

        using var rootWithKey = CreateAuthority("CN=Test Root", start, null);
        using var intermediateWithKey = CreateAuthority("CN=Test Intermediate", start, rootWithKey);

        Root = X509CertificateLoader.LoadCertificate(rootWithKey.RawData);
        Intermediate = X509CertificateLoader.LoadCertificate(intermediateWithKey.RawData);

        Leaf = IssueEc(
            "CN=Test Issuer",
            intermediateWithKey,
            start - TimeSpan.FromDays(1),
            start + TimeSpan.FromDays(1),
            IssuerUri
        );
        ExpiredLeaf = IssueEc(
            "CN=Test Expired Issuer",
            intermediateWithKey,
            start - TimeSpan.FromDays(10),
            start - TimeSpan.FromDays(2),
            IssuerUri
        );

        using var selfIssuedKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var selfIssuedRequest = new CertificateRequest(
            "CN=Test Self-Issued Issuer",
            selfIssuedKey,
            HashAlgorithmName.SHA256
        );
        SelfIssuedLeaf = selfIssuedRequest.CreateSelfSigned(
            start - TimeSpan.FromDays(1),
            start + TimeSpan.FromDays(1)
        );
    }

    /// <summary>
    /// Gets the self-signed root certificate, without its private key.
    /// </summary>
    public X509Certificate2 Root { get; }

    /// <summary>
    /// Gets the intermediate certificate the root issued, without its private key.
    /// </summary>
    public X509Certificate2 Intermediate { get; }

    /// <summary>
    /// Gets a P-256 end-entity certificate the intermediate issued, with its private key.
    /// </summary>
    public X509Certificate2 Leaf { get; }

    /// <summary>
    /// Gets a P-256 end-entity certificate the intermediate issued, with its private key, that expired before
    /// <see cref="ValidationContexts.UtcNow"/>.
    /// </summary>
    public X509Certificate2 ExpiredLeaf { get; }

    /// <summary>
    /// Gets a self-signed P-256 certificate with its private key, which no chain to the root reaches.
    /// </summary>
    public X509Certificate2 SelfIssuedLeaf { get; }

    /// <summary>
    /// Encodes certificates as the elements of an <c>x5c</c> header parameter: the base64 of each one's DER, in order.
    /// </summary>
    /// <param name="certificates">The certificates, the end-entity certificate first.</param>
    /// <returns>The elements of the <c>x5c</c> array.</returns>
    public static string[] ToX5c(params IEnumerable<X509Certificate2> certificates) =>
        [
            .. certificates.Select(certificate =>
                BinaryTextEncoding.EncodeToString(certificate.RawData, BinaryTextFormat.Base64)
            ),
        ];

    /// <summary>
    /// Signs a JWT payload with <c>ES256</c> under <paramref name="signingKey"/>, with the protected header parameters
    /// given, such as an <c>x5c</c> that <see cref="ToX5c"/> encodes.
    /// </summary>
    /// <param name="serviceProvider">The services of the JOSE library.</param>
    /// <param name="signingKey">The P-256 key that signs.</param>
    /// <param name="headers">The protected header parameters, or <see langword="null"/> for none.</param>
    /// <param name="payloadJson">The JWT claims set as JSON.</param>
    /// <param name="cancellationToken">A token to cancel the signing.</param>
    /// <returns>The compact JWT.</returns>
    public static ValueTask<string> SignAsync(
        IServiceProvider serviceProvider,
        SecretKey signingKey,
        IEnumerable<KeyValuePair<string, object>>? headers,
        string payloadJson,
        CancellationToken cancellationToken
    )
    {
        var algorithms = serviceProvider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        if (
            !algorithms.TryGetSignatureAlgorithm(
                AlgorithmNames.DigitalSignature.EcdsaSha256,
                out var algorithm
            )
        )
            throw new InvalidOperationException("ES256 is not registered.");

        var signature = new JoseSignatureParameters(
            new JoseSigningCredentials(signingKey, algorithm)
        )
        {
            TokenType = JoseTokenTypes.Jwt,
            ProtectedHeaders = headers,
        };
        var serializer = serviceProvider.GetRequiredService<IJoseSerializer>();
        var encoder = serializer.CreateEncoder(new JoseSigningParameters(signature));
        return encoder.EncodeAsync(payloadJson, cancellationToken);
    }

    /// <summary>
    /// Creates a signing key from <paramref name="leaf"/> and its issuers' certificates.
    /// </summary>
    /// <param name="factory">The factory that builds the key.</param>
    /// <param name="leaf">The end-entity certificate with its private key.</param>
    /// <returns>The new key, carrying the intermediate and the root as its issuers' certificates.</returns>
    public SecretKey CreateSigningKey(ISecretKeyFactory factory, X509Certificate2 leaf)
    {
        var certificates = new X509Certificate2Collection { leaf, Intermediate, Root };
        return factory.Create(new KeyMetadata(), certificates);
    }

    /// <inheritdoc />
    public void Dispose()
    {
        Root.Dispose();
        Intermediate.Dispose();
        Leaf.Dispose();
        ExpiredLeaf.Dispose();
        SelfIssuedLeaf.Dispose();
    }

    /// <summary>
    /// Creates a P-256 certification authority certificate with its private key, self-signed or issued by
    /// <paramref name="issuer"/>.
    /// </summary>
    /// <param name="subject">The subject.</param>
    /// <param name="start">The time the certificate is valid around.</param>
    /// <param name="issuer">The issuing authority with its private key, or <c>null</c> for a self-signed root.</param>
    /// <returns>The certificate with its private key.</returns>
    private static X509Certificate2 CreateAuthority(
        string subject,
        DateTimeOffset start,
        X509Certificate2? issuer
    )
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,
                true
            )
        );

        if (issuer is null)
        {
            return request.CreateSelfSigned(
                start - TimeSpan.FromDays(30),
                start + TimeSpan.FromDays(30)
            );
        }

        var serialNumber = RandomNumberGenerator.GetBytes(8);
        using var issued = request.Create(
            issuer,
            start - TimeSpan.FromDays(20),
            start + TimeSpan.FromDays(20),
            serialNumber
        );
        return issued.CopyWithPrivateKey(key);
    }

    /// <summary>
    /// Creates a P-256 end-entity certificate that <paramref name="issuer"/> issued, with its private key and a URI
    /// Subject Alternative Name.
    /// </summary>
    /// <param name="subject">The subject.</param>
    /// <param name="issuer">The issuing authority with its private key.</param>
    /// <param name="notBefore">The start of the validity.</param>
    /// <param name="notAfter">The end of the validity.</param>
    /// <param name="uri">The URI Subject Alternative Name.</param>
    /// <returns>The certificate with its private key.</returns>
    private static X509Certificate2 IssueEc(
        string subject,
        X509Certificate2 issuer,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter,
        string uri
    )
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddUri(new Uri(uri));
        request.CertificateExtensions.Add(names.Build());
        var serialNumber = RandomNumberGenerator.GetBytes(8);
        using var issued = request.Create(issuer, notBefore, notAfter, serialNumber);
        return issued.CopyWithPrivateKey(key);
    }
}
