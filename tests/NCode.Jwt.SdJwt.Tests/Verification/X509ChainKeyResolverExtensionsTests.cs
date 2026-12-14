// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography.X509Certificates;
using NCode.Jose;
using NCode.Jwt.SdJwt.Verification;
using NCode.Jwt.Validation;
using NCode.PropertyBag;
using NCode.Secrets.Collections;
using NCode.Secrets.Keys;

namespace NCode.Jwt.SdJwt.Tests.Verification;

// See ADR-1652 decisions 3 and 5.
public sealed class X509ChainKeyResolverExtensionsTests : BaseTests
{
    /// <summary>
    /// Gets the end-entity certificate record a resolver leaves in the property bag.
    /// </summary>
    private static X509ChainIssuer Issuer { get; } =
        new("CN=Test Issuer", [SdJwtTestCertificates.IssuerUri]);

    private SdJwtTestCertificates Certificates { get; } = new();

    /// <inheritdoc />
    protected override ValueTask DisposeAsyncCore()
    {
        Certificates.Dispose();
        return base.DisposeAsyncCore();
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
    public async Task UseX509CertificateChain_ResolverThatRecordsNoCertificate_ThrowsInvalidCertificate()
    {
        var resolver = CreateStrictMock<IX509ChainKeyResolver>();
        var token = CreateStrictMock<JoseToken>().Object;
        var propertyBag = new PropertyBagDictionary();
        var keyProvider = CreateStrictMock<ISecretKeyCollectionProvider>().Object;
        List<SecretKey> keys = [];
        resolver
            .Setup(x =>
                x.ResolveAsync(
                    token,
                    It.IsAny<IReadOnlyList<X509Certificate2>>(),
                    X509RevocationMode.NoCheck,
                    propertyBag,
                    CancellationToken.None
                )
            )
            .Returns(new ValueTask<IEnumerable<SecretKey>>(keys))
            .Verifiable();
        var parameters = new JwtValidationParameters().UseX509CertificateChain(
            resolver.Object,
            [Certificates.Root]
        );
        var resolve = parameters.ResolveValidationKeysAsync;
        Assert.NotNull(resolve);

        var exception = await Assert.ThrowsAsync<JwtValidationException>(async () =>
            await resolve(token, propertyBag, keyProvider, CancellationToken.None)
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidCertificate, exception.FailureCode);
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
