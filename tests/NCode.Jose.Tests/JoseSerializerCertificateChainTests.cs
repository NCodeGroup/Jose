// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Exceptions;
using NCode.Secrets;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests;

// See ADR-1681.
public sealed class JoseSerializerCertificateChainTests : BaseTests
{
    /// <summary>
    /// Gets the fixed time the certificates are valid around.
    /// </summary>
    private static DateTimeOffset StartTime { get; } = new(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>
    /// Gets the services of the Secrets and JOSE libraries, which the test disposes.
    /// </summary>
    private ServiceProvider ServiceProvider { get; }

    /// <summary>
    /// Gets the JOSE serializer under test.
    /// </summary>
    private IJoseSerializer Serializer { get; }

    /// <summary>
    /// Gets the <c>ES256</c> signature algorithm.
    /// </summary>
    private SignatureAlgorithm Es256 { get; }

    /// <summary>
    /// Gets the self-signed root certificate, without its private key.
    /// </summary>
    private X509Certificate2 Root { get; }

    /// <summary>
    /// Gets the P-256 end-entity certificate the root issued, with its private key.
    /// </summary>
    private X509Certificate2 Leaf { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="JoseSerializerCertificateChainTests"/> class with the services and
    /// a root that issued an end-entity certificate.
    /// </summary>
    public JoseSerializerCertificateChainTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();
        Serializer = ServiceProvider.GetRequiredService<IJoseSerializer>();
        var algorithms = ServiceProvider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        if (
            !algorithms.TryGetSignatureAlgorithm(
                AlgorithmNames.DigitalSignature.EcdsaSha256,
                out var es256
            )
        )
            throw new InvalidOperationException("ES256 is not registered.");
        Es256 = es256;

        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest("CN=Test Root", rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(true, false, 0, true)
        );
        using var rootWithKey = rootRequest.CreateSelfSigned(
            StartTime.AddDays(-30),
            StartTime.AddDays(30)
        );
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest("CN=Test Leaf", leafKey, HashAlgorithmName.SHA256);
        using var issued = leafRequest.Create(
            rootWithKey,
            StartTime.AddDays(-1),
            StartTime.AddDays(1),
            RandomNumberGenerator.GetBytes(8)
        );
        Leaf = issued.CopyWithPrivateKey(leafKey);
        Root = X509CertificateLoader.LoadCertificate(rootWithKey.RawData);
    }

    /// <inheritdoc />
    protected override async ValueTask DisposeAsyncCore()
    {
        Root.Dispose();
        Leaf.Dispose();
        await ServiceProvider.DisposeAsync();
        await base.DisposeAsyncCore();
    }

    /// <summary>
    /// Encodes a certificate as an element of an <c>x5c</c> header parameter: the base64 of its DER.
    /// </summary>
    /// <param name="certificate">The certificate.</param>
    /// <returns>The element.</returns>
    private static string ToBase64(X509Certificate2 certificate) =>
        BinaryTextEncoding.EncodeToString(certificate.RawData, BinaryTextFormat.Base64);

    /// <summary>
    /// Creates signing credentials whose key carries the end-entity certificate and the root as its issuer's.
    /// </summary>
    /// <returns>The <c>ES256</c> credentials.</returns>
    private JoseSigningCredentials CreateCertificateCredentials()
    {
        var key = SecretKeyFactory.Create(
            new KeyMetadata(),
            new X509Certificate2Collection { Leaf, Root }
        );
        return new JoseSigningCredentials(key, Es256);
    }

    /// <summary>
    /// Signs an empty JSON object as a compact JWS and reads its protected header.
    /// </summary>
    /// <param name="signature">The signature's options.</param>
    /// <param name="cancellationToken">A token to cancel the signing.</param>
    /// <returns>The protected header.</returns>
    private async ValueTask<JsonElement> EncodeHeaderAsync(
        JoseSignatureParameters signature,
        CancellationToken cancellationToken
    )
    {
        var encoder = Serializer.CreateEncoder(new JoseSigningParameters(signature));
        var token = await encoder.EncodeAsync("{}", cancellationToken);
        var segment = token[..token.IndexOf('.', StringComparison.Ordinal)];
        var bytes = BinaryTextEncoding.DecodeToArray(segment, BinaryTextFormat.Base64UrlStrict);
        return JsonElement.Parse(bytes);
    }

    /// <summary>
    /// Reads the elements of a header's <c>x5c</c> header parameter.
    /// </summary>
    /// <param name="header">The protected header.</param>
    /// <returns>The elements, in order.</returns>
    private static string[] ReadChain(JsonElement header) =>
        [
            .. header
                .GetProperty(JoseClaimNames.Header.X5c)
                .EnumerateArray()
                .Select(x => x.GetString() ?? string.Empty),
        ];

    #region EncodeAsync Tests

    [Fact]
    public async Task EncodeAsync_WhenTheChainIsIncluded_WritesTheKeyCertificateThenItsIssuers()
    {
        var signature = new JoseSignatureParameters(CreateCertificateCredentials())
        {
            IncludeCertificateChain = true,
        };

        var header = await EncodeHeaderAsync(signature, CancellationToken.None);

        Assert.Equal([ToBase64(Leaf), ToBase64(Root)], ReadChain(header));
    }

    [Fact]
    public async Task EncodeAsync_WhenProtectedHeadersHoldX5c_ReplacesIt()
    {
        var signature = new JoseSignatureParameters(CreateCertificateCredentials())
        {
            IncludeCertificateChain = true,
            ProtectedHeaders = new Dictionary<string, object>
            {
                [JoseClaimNames.Header.X5c] = new[] { "AAAA" },
            },
        };

        var header = await EncodeHeaderAsync(signature, CancellationToken.None);

        Assert.Equal([ToBase64(Leaf), ToBase64(Root)], ReadChain(header));
    }

    [Fact]
    public async Task EncodeAsync_WhenTheUnprotectedHeaderHoldsX5cBesideTheChain_ThrowsJoseException()
    {
        var signature = new JoseSignatureParameters(CreateCertificateCredentials())
        {
            IncludeCertificateChain = true,
            UnprotectedHeaders = new Dictionary<string, object>
            {
                [JoseClaimNames.Header.X5c] = new[] { "AAAA" },
            },
        };
        var options = new JoseSigningParameters(signature)
        {
            Format = JoseSerializationFormat.Flattened,
        };
        var encoder = Serializer.CreateEncoder(options);

        var exception = await Assert.ThrowsAsync<JoseException>(async () =>
            await encoder.EncodeAsync("{}", CancellationToken.None)
        );

        Assert.Equal(
            "The 'x5c' header parameter is in more than one header of the JOSE JSON serialization, whose headers must not share a name.",
            exception.Message
        );
    }

    [Fact]
    public async Task EncodeAsync_WhenTheChainIsIncludedInTheJsonSerialization_WritesItToTheSignaturesProtectedHeader()
    {
        var signature = new JoseSignatureParameters(CreateCertificateCredentials())
        {
            IncludeCertificateChain = true,
        };
        var options = new JoseSigningParameters(signature)
        {
            Format = JoseSerializationFormat.General,
        };
        var encoder = Serializer.CreateEncoder(options);

        var token = await encoder.EncodeAsync("{}", CancellationToken.None);

        var signatures = JsonElement.Parse(token).GetProperty(JoseClaimNames.Json.Signatures);
        var segment = signatures[0].GetProperty(JoseClaimNames.Json.Protected).GetString();
        Assert.NotNull(segment);
        var bytes = BinaryTextEncoding.DecodeToArray(segment, BinaryTextFormat.Base64UrlStrict);
        var header = JsonElement.Parse(bytes);
        Assert.Equal([ToBase64(Leaf), ToBase64(Root)], ReadChain(header));
    }

    [Fact]
    public async Task EncodeAsync_WhenTheChainIsNotIncluded_WritesNoX5c()
    {
        var signature = new JoseSignatureParameters(CreateCertificateCredentials());

        var header = await EncodeHeaderAsync(signature, CancellationToken.None);

        Assert.False(header.TryGetProperty(JoseClaimNames.Header.X5c, out _));
    }

    [Fact]
    public async Task EncodeAsync_WhenTheKeyCarriesNoCertificate_ThrowsJoseException()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = SecretKeyFactory.CreateEcc(new KeyMetadata(), ecdsa);
        var signature = new JoseSignatureParameters(new JoseSigningCredentials(key, Es256))
        {
            IncludeCertificateChain = true,
        };

        var exception = await Assert.ThrowsAsync<JoseException>(async () =>
            await EncodeHeaderAsync(signature, CancellationToken.None)
        );

        Assert.Contains("x5c", exception.Message, StringComparison.Ordinal);
    }

    #endregion
}
