// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jwt.Validation;
using NCode.PropertyBag;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1652 decisions 3 and 4 and ADR-1677.
public sealed class DefaultX509ChainKeyResolverTests : IAsyncLifetime, IDisposable
{
    private const string ElevenCertificates =
        "[\"AAAA\",\"AAAA\",\"AAAA\",\"AAAA\",\"AAAA\",\"AAAA\",\"AAAA\",\"AAAA\",\"AAAA\",\"AAAA\",\"AAAA\"]";

    /// <summary>
    /// Gets the services of the Secrets, JOSE and JWT libraries over a fake clock.
    /// </summary>
    private ServiceProvider Provider { get; } = ValidationContexts.CreateProvider();

    /// <summary>
    /// Gets the test certificate authority.
    /// </summary>
    private X509ChainTestCertificates Certificates { get; } = new();

    /// <inheritdoc />
    public Task InitializeAsync() => Task.CompletedTask;

    /// <inheritdoc />
    public async Task DisposeAsync() => await Provider.DisposeAsync();

    /// <inheritdoc />
    public void Dispose() => Certificates.Dispose();

    /// <summary>
    /// Creates the resolver over the provider's key factory and fake clock.
    /// </summary>
    /// <returns>The resolver.</returns>
    private DefaultX509ChainKeyResolver CreateResolver() =>
        new(
            Provider.GetRequiredService<ISecretKeyFactory>(),
            Provider.GetRequiredService<TimeProvider>()
        );

    /// <summary>
    /// Signs an empty payload with a certificate's key and the given protected header parameters, and parses it.
    /// </summary>
    /// <param name="certificate">The certificate with its private key.</param>
    /// <param name="headers">The protected header parameters, or <c>null</c> for none.</param>
    /// <param name="cancellationToken">A token to cancel the signing.</param>
    /// <returns>The parsed JWT.</returns>
    private async ValueTask<JoseToken> SignAsync(
        X509Certificate2 certificate,
        Dictionary<string, object>? headers,
        CancellationToken cancellationToken
    )
    {
        var factory = Provider.GetRequiredService<ISecretKeyFactory>();
        var signingKey = Certificates.CreateSigningKey(factory, certificate);
        var jwt = await X509ChainTestCertificates.SignAsync(
            Provider,
            signingKey,
            headers,
            "{}",
            cancellationToken
        );
        return Provider.GetRequiredService<IJoseSerializer>().Parse(jwt);
    }

    /// <summary>
    /// Signs an empty payload with the certificate's key, carrying it, the intermediate and the root in <c>x5c</c>, and
    /// parses it.
    /// </summary>
    /// <param name="leaf">The end-entity certificate with its private key.</param>
    /// <param name="cancellationToken">A token to cancel the signing.</param>
    /// <returns>The parsed JWT.</returns>
    private ValueTask<JoseToken> SignWithChainAsync(
        X509Certificate2 leaf,
        CancellationToken cancellationToken
    )
    {
        var headers = new Dictionary<string, object>
        {
            [JoseClaimNames.Header.X5c] = X509ChainTestCertificates.ToX5c(
                leaf,
                Certificates.Intermediate,
                Certificates.Root
            ),
        };
        return SignAsync(leaf, headers, cancellationToken);
    }

    /// <summary>
    /// Signs an empty payload with the issuer's key, the key of <see cref="X509ChainTestCertificates.Leaf"/>, and the
    /// given protected header parameters, and parses it.
    /// </summary>
    /// <param name="headers">The protected header parameters, or <c>null</c> for none.</param>
    /// <param name="cancellationToken">A token to cancel the signing.</param>
    /// <returns>The parsed JWT.</returns>
    private ValueTask<JoseToken> SignWithHeadersAsync(
        Dictionary<string, object>? headers,
        CancellationToken cancellationToken
    ) => SignAsync(Certificates.Leaf, headers, cancellationToken);

    /// <summary>
    /// Signs an empty payload with the issuer's key and an <c>x5c</c> header parameter of the given length: the
    /// end-entity certificate, then the intermediate certificate as many times as the length asks, so that the chain
    /// builds to the root whatever the length, and parses it.
    /// </summary>
    /// <param name="length">The number of certificates of <c>x5c</c>, at least two.</param>
    /// <param name="cancellationToken">A token to cancel the signing.</param>
    /// <returns>The parsed JWT.</returns>
    private ValueTask<JoseToken> SignWithChainOfLengthAsync(
        int length,
        CancellationToken cancellationToken
    )
    {
        var leaf = BinaryTextEncoding.EncodeToString(
            Certificates.Leaf.RawData,
            BinaryTextFormat.Base64
        );
        var intermediate = BinaryTextEncoding.EncodeToString(
            Certificates.Intermediate.RawData,
            BinaryTextFormat.Base64
        );
        var chain = new List<string>(length) { leaf };
        while (chain.Count < length)
            chain.Add(intermediate);

        var headers = new Dictionary<string, object>
        {
            [JoseClaimNames.Header.X5c] = chain.ToArray(),
        };
        return SignWithHeadersAsync(headers, cancellationToken);
    }

    #region ResolveAsync Tests

    [Fact]
    public async Task ResolveAsync_TenCertificates_ReturnsTheKeyOfTheLeaf()
    {
        var token = await SignWithChainOfLengthAsync(10, CancellationToken.None);

        var keys = await CreateResolver()
            .ResolveAsync(
                token,
                [Certificates.Root],
                X509RevocationMode.NoCheck,
                new PropertyBagDictionary(),
                CancellationToken.None
            );

        var key = Assert.IsAssignableFrom<AsymmetricSecretKey>(Assert.Single(keys));
        Assert.Equal(Certificates.Leaf.RawData, key.CertificateRawData?.ToArray());
    }

    [Fact]
    public async Task ResolveAsync_ElevenCertificates_ThrowsInvalidCertificate()
    {
        var token = await SignWithChainOfLengthAsync(11, CancellationToken.None);

        var exception = await Assert.ThrowsAsync<JwtValidationException>(async () =>
            await CreateResolver()
                .ResolveAsync(
                    token,
                    [Certificates.Root],
                    X509RevocationMode.NoCheck,
                    new PropertyBagDictionary(),
                    CancellationToken.None
                )
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidCertificate, exception.FailureCode);
    }

    [Fact]
    public async Task ResolveAsync_ChainToTheAnchor_ReturnsTheKeyOfTheLeaf()
    {
        var token = await SignWithChainAsync(Certificates.Leaf, CancellationToken.None);

        var keys = await CreateResolver()
            .ResolveAsync(
                token,
                [Certificates.Root],
                X509RevocationMode.NoCheck,
                new PropertyBagDictionary(),
                CancellationToken.None
            );

        var key = Assert.IsAssignableFrom<AsymmetricSecretKey>(Assert.Single(keys));
        Assert.Equal(Certificates.Leaf.RawData, key.CertificateRawData?.ToArray());
    }

    [Fact]
    public async Task ResolveAsync_ChainToTheAnchor_RecordsTheSubjectAndTheUriNames()
    {
        var token = await SignWithChainAsync(Certificates.Leaf, CancellationToken.None);
        var propertyBag = new PropertyBagDictionary();

        await CreateResolver()
            .ResolveAsync(
                token,
                [Certificates.Root],
                X509RevocationMode.NoCheck,
                propertyBag,
                CancellationToken.None
            );

        Assert.True(propertyBag.TryGetValue(X509ChainIssuer.PropertyKey, out var issuer));
        Assert.NotNull(issuer);
        Assert.Equal("CN=Test Issuer", issuer.Subject);
        Assert.Equal([X509ChainTestCertificates.IssuerUri], issuer.UriNames.ToArray());
    }

    [Fact]
    public async Task ResolveAsync_NoX5c_ThrowsKeyNotFound()
    {
        var token = await SignWithHeadersAsync(null, CancellationToken.None);

        var exception = await Assert.ThrowsAsync<JwtValidationException>(async () =>
            await CreateResolver()
                .ResolveAsync(
                    token,
                    [Certificates.Root],
                    X509RevocationMode.NoCheck,
                    new PropertyBagDictionary(),
                    CancellationToken.None
                )
        );

        Assert.Equal(JwtValidationFailureCodes.KeyNotFound, exception.FailureCode);
    }

    [Theory]
    [InlineData("\"MIIB\"")]
    [InlineData("[]")]
    [InlineData("[42]")]
    [InlineData("[\"not base64!\"]")]
    [InlineData("[\"AAAA\"]")]
    [InlineData(ElevenCertificates)]
    public async Task ResolveAsync_MalformedX5c_ThrowsInvalidCertificate(string x5c)
    {
        var headers = new Dictionary<string, object>
        {
            [JoseClaimNames.Header.X5c] = JsonElement.Parse(x5c),
        };
        var token = await SignWithHeadersAsync(headers, CancellationToken.None);

        var exception = await Assert.ThrowsAsync<JwtValidationException>(async () =>
            await CreateResolver()
                .ResolveAsync(
                    token,
                    [Certificates.Root],
                    X509RevocationMode.NoCheck,
                    new PropertyBagDictionary(),
                    CancellationToken.None
                )
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidCertificate, exception.FailureCode);
    }

    [Fact]
    public async Task ResolveAsync_AnchorThatIsNotTheRoot_ThrowsInvalidCertificate()
    {
        var token = await SignWithChainAsync(Certificates.Leaf, CancellationToken.None);

        var exception = await Assert.ThrowsAsync<JwtValidationException>(async () =>
            await CreateResolver()
                .ResolveAsync(
                    token,
                    [Certificates.SelfIssuedLeaf],
                    X509RevocationMode.NoCheck,
                    new PropertyBagDictionary(),
                    CancellationToken.None
                )
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidCertificate, exception.FailureCode);
    }

    [Fact]
    public async Task ResolveAsync_ExpiredLeaf_ThrowsInvalidCertificate()
    {
        var token = await SignWithChainAsync(Certificates.ExpiredLeaf, CancellationToken.None);

        var exception = await Assert.ThrowsAsync<JwtValidationException>(async () =>
            await CreateResolver()
                .ResolveAsync(
                    token,
                    [Certificates.Root],
                    X509RevocationMode.NoCheck,
                    new PropertyBagDictionary(),
                    CancellationToken.None
                )
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidCertificate, exception.FailureCode);
    }

    [Fact]
    public async Task ResolveAsync_CanceledToken_ThrowsOperationCanceledException()
    {
        var token = await SignWithChainAsync(Certificates.Leaf, CancellationToken.None);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await CreateResolver()
                .ResolveAsync(
                    token,
                    [Certificates.Root],
                    X509RevocationMode.NoCheck,
                    new PropertyBagDictionary(),
                    new CancellationToken(canceled: true)
                )
        );
    }

    [Fact]
    public async Task ResolveAsync_NullToken_ThrowsArgumentNullException()
    {
        var exception = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await CreateResolver()
                .ResolveAsync(
                    null!,
                    [Certificates.Root],
                    X509RevocationMode.NoCheck,
                    new PropertyBagDictionary(),
                    CancellationToken.None
                )
        );

        Assert.Equal("token", exception.ParamName);
    }

    [Fact]
    public async Task ResolveAsync_NullTrustAnchors_ThrowsArgumentNullException()
    {
        var token = await SignWithChainAsync(Certificates.Leaf, CancellationToken.None);

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await CreateResolver()
                .ResolveAsync(
                    token,
                    null!,
                    X509RevocationMode.NoCheck,
                    new PropertyBagDictionary(),
                    CancellationToken.None
                )
        );

        Assert.Equal("trustAnchors", exception.ParamName);
    }

    [Fact]
    public async Task ResolveAsync_NullPropertyBag_ThrowsArgumentNullException()
    {
        var token = await SignWithChainAsync(Certificates.Leaf, CancellationToken.None);

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await CreateResolver()
                .ResolveAsync(
                    token,
                    [Certificates.Root],
                    X509RevocationMode.NoCheck,
                    null!,
                    CancellationToken.None
                )
        );

        Assert.Equal("propertyBag", exception.ParamName);
    }

    [Fact]
    public async Task ResolveAsync_NoTrustAnchor_ThrowsArgumentExceptionBeforeTheHeaderIsRead()
    {
        var token = await SignWithHeadersAsync(null, CancellationToken.None);

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await CreateResolver()
                .ResolveAsync(
                    token,
                    [],
                    X509RevocationMode.NoCheck,
                    new PropertyBagDictionary(),
                    CancellationToken.None
                )
        );

        Assert.Equal("trustAnchors", exception.ParamName);
    }

    #endregion

    #region CreateAnchorPolicy Tests

    [Fact]
    public void CreateAnchorPolicy_RevocationCheck_TrustsTheAnchorsAloneWithThatMode()
    {
        var policy = DefaultX509ChainKeyResolver.CreateAnchorPolicy(
            [Certificates.Root],
            X509RevocationMode.Online
        );

        Assert.Equal(X509ChainTrustMode.CustomRootTrust, policy.TrustMode);
        Assert.Equal(X509RevocationMode.Online, policy.RevocationMode);
        Assert.Equal(Certificates.Root.RawData, Assert.Single(policy.CustomTrustStore).RawData);
        Assert.Empty(policy.ExtraStore);
    }

    #endregion
}
