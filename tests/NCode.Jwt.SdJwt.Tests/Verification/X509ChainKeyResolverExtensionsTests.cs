// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jwt.SdJwt.Verification;
using NCode.Jwt.Validation;
using NCode.PropertyBag;
using NCode.Secrets.Collections;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.SdJwt.Tests.Verification;

// See ADR-1652 decisions 3 and 5 and ADR-1664.
public sealed class X509ChainKeyResolverExtensionsTests : BaseTests
{
    /// <summary>
    /// Gets the end-entity certificate record a resolver leaves in the property bag.
    /// </summary>
    private static X509ChainIssuer Issuer { get; } =
        new("CN=Test Issuer", [SdJwtTestCertificates.IssuerUri]);

    private SdJwtTestHost Host { get; } = new();

    private SdJwtTestCertificates Certificates { get; } = new();

    /// <inheritdoc />
    protected override async ValueTask DisposeAsyncCore()
    {
        Certificates.Dispose();
        await Host.DisposeAsync();
        await base.DisposeAsyncCore();
    }

    /// <summary>
    /// Signs a JWT that isn't an SD-JWT with the end-entity certificate's key, carrying the end-entity and intermediate
    /// certificates in <c>x5c</c>.
    /// </summary>
    /// <param name="payloadJson">The JWT claims set as JSON.</param>
    /// <param name="cancellationToken">A token to cancel the signing.</param>
    /// <returns>The compact JWT.</returns>
    private ValueTask<string> SignWithChainAsync(
        string payloadJson,
        CancellationToken cancellationToken
    )
    {
        var factory = Host.ServiceProvider.GetRequiredService<ISecretKeyFactory>();
        var signingKey = Certificates.CreateSigningKey(factory, Certificates.Leaf);
        string[] chain =
        [
            BinaryTextEncoding.EncodeToString(Certificates.Leaf.RawData, BinaryTextFormat.Base64),
            BinaryTextEncoding.EncodeToString(
                Certificates.Intermediate.RawData,
                BinaryTextFormat.Base64
            ),
        ];
        var signature = new JoseSignatureOptions(Host.CreateCredentials(signingKey))
        {
            TokenType = JoseTokenTypes.Jwt,
            ProtectedHeaders = new Dictionary<string, object>
            {
                [JoseClaimNames.Header.X5c] = chain,
            },
        };
        var encoder = Host.JoseSerializer.CreateEncoder(new JoseSigningOptions(signature));
        return encoder.EncodeAsync(payloadJson, cancellationToken);
    }

    /// <summary>
    /// Validates a JWT with the JWT validator, under parameters that take its key from its <c>x5c</c> chain, which
    /// must build to the root.
    /// </summary>
    /// <param name="jwt">The compact JWT.</param>
    /// <param name="resolver">The resolver that builds the chain.</param>
    /// <param name="cancellationToken">A token to cancel the validation.</param>
    /// <returns>The result of the validation.</returns>
    private ValueTask<JwtValidationResult> ValidateAsync(
        string jwt,
        IX509ChainKeyResolver resolver,
        CancellationToken cancellationToken
    )
    {
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [SdJwtTestHost.Es256],
        }.UseX509CertificateChain(resolver, [Certificates.Root]);
        var validator = Host.ServiceProvider.GetRequiredService<IJwtValidator>();
        return validator.ValidateAsync(jwt, parameters, cancellationToken);
    }

    /// <summary>
    /// Sets the resolver to answer a call that names the root as its one anchor, runs the parameters' key resolution,
    /// and asserts that the answer comes back unchanged.
    /// </summary>
    /// <param name="resolver">The strict mock of the resolver.</param>
    /// <param name="parameters">The parameters whose key resolution runs.</param>
    /// <param name="revocationMode">The revocation mode the resolver must receive.</param>
    /// <param name="cancellationToken">A token the resolver must receive.</param>
    private async ValueTask AssertResolvesAsync(
        Mock<IX509ChainKeyResolver> resolver,
        JwtValidationParameters parameters,
        X509RevocationMode revocationMode,
        CancellationToken cancellationToken
    )
    {
        var token = CreateStrictMock<JoseToken>().Object;
        var propertyBag = new PropertyBagDictionary();
        var keyProvider = CreateStrictMock<ISecretKeyCollectionProvider>().Object;
        List<SecretKey> expected = [];
        resolver
            .Setup(x =>
                x.ResolveAsync(
                    token,
                    It.Is<IReadOnlyList<X509Certificate2>>(anchors =>
                        anchors.Count == 1 && anchors[0] == Certificates.Root
                    ),
                    revocationMode,
                    propertyBag,
                    cancellationToken
                )
            )
            .Callback<
                JoseToken,
                IReadOnlyList<X509Certificate2>,
                X509RevocationMode,
                IPropertyBag,
                CancellationToken
            >((_, _, _, bag, _) => bag.SetValue(X509ChainIssuer.PropertyKey, Issuer))
            .Returns(new ValueTask<IEnumerable<SecretKey>>(expected))
            .Verifiable();
        var resolve = parameters.ResolveValidationKeysAsync;
        Assert.NotNull(resolve);

        var keys = await resolve(token, propertyBag, keyProvider, cancellationToken);

        Assert.Same(expected, keys);
    }

    #region UseX509CertificateChain Tests

    [Fact]
    public void UseX509CertificateChain_TwoArguments_ReturnsTheSameParameters()
    {
        var resolver = CreateStrictMock<IX509ChainKeyResolver>();
        var parameters = new JwtValidationParameters();

        var returned = parameters.UseX509CertificateChain(resolver.Object, [Certificates.Root]);

        Assert.Same(parameters, returned);
    }

    [Fact]
    public async Task UseX509CertificateChain_TwoArguments_ChecksNoRevocation()
    {
        var resolver = CreateStrictMock<IX509ChainKeyResolver>();
        var parameters = new JwtValidationParameters().UseX509CertificateChain(
            resolver.Object,
            [Certificates.Root]
        );

        await AssertResolvesAsync(
            resolver,
            parameters,
            X509RevocationMode.NoCheck,
            CancellationToken.None
        );
    }

    [Fact]
    public async Task UseX509CertificateChain_ThreeArguments_PassesTheRevocationMode()
    {
        var resolver = CreateStrictMock<IX509ChainKeyResolver>();
        var parameters = new JwtValidationParameters().UseX509CertificateChain(
            resolver.Object,
            [Certificates.Root],
            X509RevocationMode.Online
        );

        await AssertResolvesAsync(
            resolver,
            parameters,
            X509RevocationMode.Online,
            CancellationToken.None
        );
    }

    [Fact]
    public async Task UseX509CertificateChain_AnchorsChangedAfterTheCall_StillPassesOne()
    {
        var resolver = CreateStrictMock<IX509ChainKeyResolver>();
        var anchors = new List<X509Certificate2> { Certificates.Root };
        var parameters = new JwtValidationParameters().UseX509CertificateChain(
            resolver.Object,
            anchors,
            X509RevocationMode.NoCheck
        );
        anchors.Add(Certificates.SelfIssuedLeaf);

        await AssertResolvesAsync(
            resolver,
            parameters,
            X509RevocationMode.NoCheck,
            CancellationToken.None
        );
    }

    [Fact]
    public void UseX509CertificateChain_NoAnchor_Throws()
    {
        var resolver = CreateStrictMock<IX509ChainKeyResolver>();

        var exception = Assert.Throws<ArgumentException>(() =>
            new JwtValidationParameters().UseX509CertificateChain(resolver.Object, [])
        );

        Assert.Equal("trustAnchors", exception.ParamName);
    }

    [Fact]
    public void UseX509CertificateChain_NullAnchor_Throws()
    {
        var resolver = CreateStrictMock<IX509ChainKeyResolver>();

        var exception = Assert.Throws<ArgumentException>(() =>
            new JwtValidationParameters().UseX509CertificateChain(resolver.Object, [null!])
        );

        Assert.Equal("trustAnchors", exception.ParamName);
    }

    [Fact]
    public void UseX509CertificateChain_UndefinedRevocationMode_Throws()
    {
        var resolver = CreateStrictMock<IX509ChainKeyResolver>();

        var exception = Assert.Throws<ArgumentException>(() =>
            new JwtValidationParameters().UseX509CertificateChain(
                resolver.Object,
                [Certificates.Root],
                (X509RevocationMode)42
            )
        );

        Assert.Equal("revocationMode", exception.ParamName);
    }

    [Fact]
    public void UseX509CertificateChain_NullResolver_Throws()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new JwtValidationParameters().UseX509CertificateChain(null!, [Certificates.Root])
        );

        Assert.Equal("resolver", exception.ParamName);
    }

    [Fact]
    public async Task UseX509CertificateChain_ResolverThatRecordsNoCertificate_FailsWithInvalidCertificate()
    {
        var jwt = await SignWithChainAsync(
            $$"""{"iss":"{{SdJwtTestCertificates.IssuerUri}}"}""",
            CancellationToken.None
        );
        var factory = Host.ServiceProvider.GetRequiredService<ISecretKeyFactory>();
        var key = factory.Create(new KeyMetadata(), Certificates.Leaf);
        var resolver = CreateStrictMock<IX509ChainKeyResolver>();
        resolver
            .Setup(x =>
                x.ResolveAsync(
                    It.IsAny<JoseToken>(),
                    It.IsAny<IReadOnlyList<X509Certificate2>>(),
                    X509RevocationMode.NoCheck,
                    It.IsAny<IPropertyBag>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Returns(new ValueTask<IEnumerable<SecretKey>>([key]))
            .Verifiable();

        var result = await ValidateAsync(jwt, resolver.Object, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.InvalidCertificate, result.FailureCode);
    }

    [Fact]
    public void UseX509CertificateChain_WhenCalled_AddsTheIssuerRequirement()
    {
        var resolver = CreateStrictMock<IX509ChainKeyResolver>();

        var parameters = new JwtValidationParameters().UseX509CertificateChain(
            resolver.Object,
            [Certificates.Root]
        );

        Assert.Single(parameters.Requirements.OfType<X509ChainIssuerRequirement>());
    }

    [Fact]
    public void UseX509CertificateChain_CalledTwice_AddsTheIssuerRequirementOnce()
    {
        var resolver = CreateStrictMock<IX509ChainKeyResolver>();

        var parameters = new JwtValidationParameters()
            .UseX509CertificateChain(resolver.Object, [Certificates.Root])
            .UseX509CertificateChain(resolver.Object, [Certificates.Root]);

        Assert.Single(parameters.Requirements.OfType<X509ChainIssuerRequirement>());
    }

    [Fact]
    public async Task UseX509CertificateChain_JwtWhoseIssIsAUriNameOfTheCertificate_IsValid()
    {
        var jwt = await SignWithChainAsync(
            $$"""{"iss":"{{SdJwtTestCertificates.IssuerUri}}"}""",
            CancellationToken.None
        );
        var resolver = Host.ServiceProvider.GetRequiredService<IX509ChainKeyResolver>();

        var result = await ValidateAsync(jwt, resolver, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task UseX509CertificateChain_JwtWhoseIssIsNotAUriNameOfTheCertificate_FailsWithInvalidIssuer()
    {
        var jwt = await SignWithChainAsync(
            """{"iss":"https://other.example/vc"}""",
            CancellationToken.None
        );
        var resolver = Host.ServiceProvider.GetRequiredService<IX509ChainKeyResolver>();

        var result = await ValidateAsync(jwt, resolver, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
    }

    [Fact]
    public async Task UseX509CertificateChain_JwtWithoutIss_IsValid()
    {
        var jwt = await SignWithChainAsync("""{"sub":"alice"}""", CancellationToken.None);
        var resolver = Host.ServiceProvider.GetRequiredService<IX509ChainKeyResolver>();

        var result = await ValidateAsync(jwt, resolver, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public void UseX509CertificateChain_NullAnchors_Throws()
    {
        var resolver = CreateStrictMock<IX509ChainKeyResolver>();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new JwtValidationParameters().UseX509CertificateChain(resolver.Object, null!)
        );

        Assert.Equal("trustAnchors", exception.ParamName);
    }

    [Fact]
    public void UseX509CertificateChain_NullParameters_Throws()
    {
        var resolver = CreateStrictMock<IX509ChainKeyResolver>();
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.UseX509CertificateChain(resolver.Object, [Certificates.Root])
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    #endregion
}
