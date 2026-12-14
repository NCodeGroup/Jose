// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Encoding;
using NCode.Jwt.Validation;
using NCode.PropertyBag;
using NCode.Secrets.Collections;
using NCode.Secrets.Keys;

namespace NCode.Jose.Discovery.Tests;

/// <summary>
/// Provides unit tests for the <see cref="JwtValidationParametersDiscoveryExtensions"/> class.
/// </summary>
public class JwtValidationParametersDiscoveryExtensionsTests : IDisposable
{
    private const string Issuer = "https://issuer.example";

    private MockRepository Mocks { get; } = new(MockBehavior.Strict);

    /// <inheritdoc />
    public void Dispose()
    {
        Mocks.Verify();
    }

    private async ValueTask<IEnumerable<SecretKey>> ResolveAsync(
        IJsonWebKeySetSource source,
        string headerJson,
        CancellationToken cancellationToken
    )
    {
        var parameters = new JwtValidationParameters().UseJsonWebKeySetSource(source);
        var resolve = parameters.ResolveValidationKeysAsync;
        Assert.NotNull(resolve);

        var token = new HeaderToken(headerJson);
        var propertyBag = Mocks.Create<IPropertyBag>().Object;
        var secretKeyCollectionProvider = Mocks.Create<ISecretKeyCollectionProvider>().Object;
        return await resolve(token, propertyBag, secretKeyCollectionProvider, cancellationToken);
    }

    private static async ValueTask<string> EncodeAsync(
        DiscoveryTestHost host,
        SecretKey signingKey,
        CancellationToken cancellationToken
    )
    {
        return await EncodeAsync(host, signingKey, Issuer, cancellationToken);
    }

    private static async ValueTask<string> EncodeAsync(
        DiscoveryTestHost host,
        SecretKey signingKey,
        string issuer,
        CancellationToken cancellationToken
    )
    {
        var provider = host.Services.GetRequiredService<IAlgorithmCollectionProvider>();
        Assert.True(provider.Collection.TryGetSignatureAlgorithm("ES256", out var es256));

        var now = host.TimeProvider.GetUtcNow();
        var encoder = host.Services.GetRequiredService<IJwtEncoder>();
        return await encoder.EncodeAsync(
            new JwtEncodingParameters
            {
                SigningCredentials = new JoseSigningCredentials(signingKey, es256),
                Issuer = issuer,
                IssuedAt = now,
                NotBefore = now,
                Expires = now.AddMinutes(5),
                SubjectClaims = [new Claim("sub", "alice")],
            },
            cancellationToken
        );
    }

    private Mock<IProviderMetadataSource> CreateMetadataSource(string issuer)
    {
        var source = Mocks.Create<IProviderMetadataSource>();
        source.Setup(x => x.Issuer).Returns(issuer).Verifiable();
        return source;
    }

    private static DiscoveryTestHost CreateProviderHost()
    {
        return new DiscoveryTestHost(configureMetadataSource: options => options.Issuer = Issuer);
    }

    private static HttpResponseMessage CreateMetadata(string issuer)
    {
        return StubHttpMessageHandler.Json(
            $$"""{"issuer":"{{issuer}}","jwks_uri":"https://keys.example/jwks"}""",
            "application/json"
        );
    }

    /// <summary>
    /// Creates a host whose metadata source reads JWT VC Issuer Metadata of the issuer.
    /// </summary>
    /// <returns>The host.</returns>
    private static DiscoveryTestHost CreateJwtVcIssuerHost()
    {
        return new DiscoveryTestHost(configureMetadataSource: options =>
        {
            options.Issuer = Issuer;
            options.Kind = ProviderMetadataKinds.JwtVcIssuer;
        });
    }

    /// <summary>
    /// Creates a JWT VC Issuer Metadata response that holds the key set inline in <c>jwks</c>.
    /// </summary>
    /// <param name="issuer">The <c>issuer</c> the document names.</param>
    /// <param name="keySet">The JWK Set document.</param>
    /// <returns>The response.</returns>
    private static HttpResponseMessage CreateJwtVcIssuerMetadata(string issuer, string keySet)
    {
        return StubHttpMessageHandler.Json(
            $$"""{"issuer":"{{issuer}}","jwks":{{keySet}}}""",
            "application/json"
        );
    }

    private async ValueTask<IEnumerable<SecretKey>> ResolveByIssuerAsync(
        IEnumerable<IProviderMetadataSource> sources,
        JoseToken token,
        CancellationToken cancellationToken
    )
    {
        var parameters = new JwtValidationParameters().UseProviderMetadataSources(sources);
        var resolve = parameters.ResolveValidationKeysAsync;
        Assert.NotNull(resolve);

        var propertyBag = Mocks.Create<IPropertyBag>().Object;
        var secretKeyCollectionProvider = Mocks.Create<ISecretKeyCollectionProvider>().Object;
        return await resolve(token, propertyBag, secretKeyCollectionProvider, cancellationToken);
    }

    private static async ValueTask<JwtValidationResult> ValidateByIssuerAsync(
        DiscoveryTestHost host,
        string token,
        CancellationToken cancellationToken
    )
    {
        var validator = host.Services.GetRequiredService<IJwtValidator>();
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["ES256"] }
            .UseProviderMetadataSources(host.MetadataSource)
            .ValidateIssuer(Issuer);
        return await validator.ValidateAsync(token, parameters, cancellationToken);
    }

    private static async ValueTask<JwtValidationResult> ValidateAsync(
        DiscoveryTestHost host,
        string token,
        CancellationToken cancellationToken
    )
    {
        var validator = host.Services.GetRequiredService<IJwtValidator>();
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["ES256"] }
            .UseJsonWebKeySetSource(host.Source)
            .ValidateIssuer(Issuer);
        return await validator.ValidateAsync(token, parameters, cancellationToken);
    }

    #region UseJsonWebKeySetSource Tests

    [Fact]
    public void UseJsonWebKeySetSource_WhenTheSourceIsNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters();

        Assert.Throws<ArgumentNullException>(() => parameters.UseJsonWebKeySetSource(null!));
    }

    [Fact]
    public async Task UseJsonWebKeySetSource_WhenCalled_SetsTheResolverAndReturnsTheParameters()
    {
        await using var host = new DiscoveryTestHost();
        var parameters = new JwtValidationParameters();

        var result = parameters.UseJsonWebKeySetSource(host.Source);

        Assert.Same(parameters, result);
        Assert.NotNull(parameters.ResolveValidationKeysAsync);
    }

    [Fact]
    public async Task UseJsonWebKeySetSource_WhenTheSetServesTheSigningKey_ValidatesTheToken()
    {
        await using var host = new DiscoveryTestHost();
        var signingKey = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        var keySet = DiscoveryTestKeys.CreateKeySet(host.Services, signingKey);
        host.Stub.Enqueue(StubHttpMessageHandler.Json(keySet));
        var token = await EncodeAsync(host, signingKey, CancellationToken.None);

        var result = await ValidateAsync(host, token, CancellationToken.None);

        Assert.True(result.IsValid);
        Assert.Single(host.Stub.Requests);
    }

    [Fact]
    public async Task UseJsonWebKeySetSource_WhenTheTokenNamesAKeyThatARefreshAdds_ValidatesWithTwoRequests()
    {
        await using var host = new DiscoveryTestHost();
        var key1 = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        var key2 = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-2");
        var firstSet = DiscoveryTestKeys.CreateKeySet(host.Services, key1);
        var secondSet = DiscoveryTestKeys.CreateKeySet(host.Services, key1, key2);
        host.Stub.Enqueue(StubHttpMessageHandler.Json(firstSet));
        host.Stub.Enqueue(StubHttpMessageHandler.Json(secondSet));
        var firstToken = await EncodeAsync(host, key1, CancellationToken.None);
        var secondToken = await EncodeAsync(host, key2, CancellationToken.None);

        var first = await ValidateAsync(host, firstToken, CancellationToken.None);
        host.TimeProvider.Advance(TimeSpan.FromSeconds(30));
        var second = await ValidateAsync(host, secondToken, CancellationToken.None);

        Assert.True(first.IsValid);
        Assert.True(second.IsValid);
        Assert.Equal(2, host.Stub.Requests.Count);
    }

    [Fact]
    public async Task UseJsonWebKeySetSource_WhenTheSetHoldsNoKeyOfTheTokensKeyId_FailsWithKeyNotFound()
    {
        await using var host = new DiscoveryTestHost();
        var key1 = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        var key2 = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-2");
        var keySet = DiscoveryTestKeys.CreateKeySet(host.Services, key2);
        host.Stub.Enqueue(StubHttpMessageHandler.Json(keySet));
        var token = await EncodeAsync(host, key1, CancellationToken.None);

        var result = await ValidateAsync(host, token, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.KeyNotFound, result.FailureCode);
    }

    [Fact]
    public async Task UseJsonWebKeySetSource_WhenTheSourceCannotFetchTheSet_FailsWithFetchFailed()
    {
        await using var host = new DiscoveryTestHost();
        var signingKey = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        host.Stub.Enqueue(new HttpResponseMessage(HttpStatusCode.NotFound));
        var token = await EncodeAsync(host, signingKey, CancellationToken.None);

        var result = await ValidateAsync(host, token, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(DiscoveryFailureCodes.FetchFailed, result.FailureCode);
        var exception = Assert.IsType<JwtValidationException>(result.Exception);
        Assert.IsType<DiscoveryException>(exception.InnerException);
    }

    [Fact]
    public async Task UseJsonWebKeySetSource_WhenTheTokenNamesNoKeyId_ReturnsEveryKey()
    {
        await using var host = new DiscoveryTestHost();
        var key1 = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        var key2 = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-2");
        IReadOnlyCollection<SecretKey> served = [key1, key2];
        var source = Mocks.Create<IJsonWebKeySetSource>();
        // The strict setup also pins that a token without a kid asks the source for no key id.
        source
            .Setup(x => x.GetKeysAsync(null, It.IsAny<CancellationToken>()))
            .ReturnsAsync(served)
            .Verifiable();

        var keys = await ResolveAsync(source.Object, """{"alg":"ES256"}""", CancellationToken.None);

        Assert.Equal(["key-1", "key-2"], keys.Select(key => key.Metadata.KeyId));
    }

    [Fact]
    public async Task UseJsonWebKeySetSource_WhenTheTokenNamesAKeyId_ReturnsOnlyTheKeysWithThatKeyId()
    {
        await using var host = new DiscoveryTestHost();
        var key1 = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        var key2 = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-2");
        IReadOnlyCollection<SecretKey> served = [key1, key2];
        var source = Mocks.Create<IJsonWebKeySetSource>();
        source
            .Setup(x => x.GetKeysAsync("key-2", It.IsAny<CancellationToken>()))
            .ReturnsAsync(served)
            .Verifiable();

        var keys = await ResolveAsync(
            source.Object,
            """{"alg":"ES256","kid":"key-2"}""",
            CancellationToken.None
        );

        Assert.Equal(["key-2"], keys.Select(key => key.Metadata.KeyId));
    }

    [Theory]
    [InlineData("""{"alg":"ES256","kid":""}""")]
    [InlineData("""{"alg":"ES256","kid":5}""")]
    [InlineData("""{"alg":"ES256","kid":null}""")]
    public async Task UseJsonWebKeySetSource_WhenTheKeyIdIsNotANonEmptyString_ThrowsInvalidToken(
        string headerJson
    )
    {
        var source = Mocks.Create<IJsonWebKeySetSource>();

        var exception = await Assert.ThrowsAsync<JwtValidationException>(async () =>
            await ResolveAsync(source.Object, headerJson, CancellationToken.None)
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidToken, exception.FailureCode);
    }

    [Fact]
    public async Task UseJsonWebKeySetSource_WhenTheHeaderIsNotAnObject_ThrowsInvalidToken()
    {
        var source = Mocks.Create<IJsonWebKeySetSource>();

        var exception = await Assert.ThrowsAsync<JwtValidationException>(async () =>
            await ResolveAsync(source.Object, "[]", CancellationToken.None)
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidToken, exception.FailureCode);
    }

    [Fact]
    public async Task UseJsonWebKeySetSource_WhenTheSourceFails_ThrowsAJwtValidationExceptionWithTheSameCode()
    {
        var failure = new DiscoveryException("The set is down.")
        {
            FailureCode = DiscoveryFailureCodes.AddressRefused,
        };
        var source = Mocks.Create<IJsonWebKeySetSource>();
        source
            .Setup(x => x.GetKeysAsync("key-1", It.IsAny<CancellationToken>()))
            .ThrowsAsync(failure)
            .Verifiable();

        var exception = await Assert.ThrowsAsync<JwtValidationException>(async () =>
            await ResolveAsync(
                source.Object,
                """{"alg":"ES256","kid":"key-1"}""",
                CancellationToken.None
            )
        );

        Assert.Equal(DiscoveryFailureCodes.AddressRefused, exception.FailureCode);
        Assert.Equal("The set is down.", exception.Message);
        Assert.Same(failure, exception.InnerException);
    }

    #endregion

    #region UseProviderMetadataSources Tests

    [Fact]
    public void UseProviderMetadataSources_WhenTheSourcesAreNull_ThrowsArgumentNullException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.UseProviderMetadataSources((IEnumerable<IProviderMetadataSource>)null!)
        );

        Assert.Equal("sources", exception.ParamName);
    }

    [Fact]
    public void UseProviderMetadataSources_WhenNoSourceIsGiven_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.UseProviderMetadataSources()
        );

        Assert.Equal("sources", exception.ParamName);
    }

    [Fact]
    public void UseProviderMetadataSources_WhenASourceIsNull_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();
        var source = CreateMetadataSource(Issuer);

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.UseProviderMetadataSources(source.Object, null!)
        );

        Assert.Equal("sources", exception.ParamName);
        Assert.Contains("is null", exception.Message);
    }

    [Fact]
    public void UseProviderMetadataSources_WhenTwoSourcesNameOneIssuer_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();
        var first = CreateMetadataSource(Issuer);
        var second = CreateMetadataSource(Issuer);

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.UseProviderMetadataSources(first.Object, second.Object)
        );

        Assert.Equal("sources", exception.ParamName);
    }

    [Fact]
    public async Task UseProviderMetadataSources_WhenTheTokenIsFromAConfiguredIssuer_ValidatesAgainstTheKeysOfItsJwksUri()
    {
        await using var host = CreateProviderHost();
        var signingKey = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        var keySet = DiscoveryTestKeys.CreateKeySet(host.Services, signingKey);
        host.Stub.Enqueue(CreateMetadata(Issuer));
        host.Stub.Enqueue(StubHttpMessageHandler.Json(keySet));
        var token = await EncodeAsync(host, signingKey, CancellationToken.None);

        var result = await ValidateByIssuerAsync(host, token, CancellationToken.None);

        Assert.True(result.IsValid);
        var requests = host.Stub.Requests;
        Assert.Equal(2, requests.Count);
        Assert.Equal(
            "https://issuer.example/.well-known/openid-configuration",
            requests[0].RequestUri?.OriginalString
        );
        Assert.Equal("https://keys.example/jwks", requests[1].RequestUri?.OriginalString);
    }

    [Fact]
    public async Task UseProviderMetadataSources_WhenTheTokenIsFromAnUnconfiguredIssuer_FailsWithInvalidIssuerWithoutARequest()
    {
        await using var host = CreateProviderHost();
        var signingKey = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        var token = await EncodeAsync(
            host,
            signingKey,
            "https://other.example",
            CancellationToken.None
        );

        var result = await ValidateByIssuerAsync(host, token, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
        Assert.Empty(host.Stub.Requests);
    }

    [Fact]
    public async Task UseProviderMetadataSources_WhenTheDocumentNamesAnotherIssuer_FailsWithIssuerMismatch()
    {
        await using var host = CreateProviderHost();
        var signingKey = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        host.Stub.Enqueue(CreateMetadata("https://issuer.example/"));
        var token = await EncodeAsync(host, signingKey, CancellationToken.None);

        var result = await ValidateByIssuerAsync(host, token, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(DiscoveryFailureCodes.IssuerMismatch, result.FailureCode);
        var exception = Assert.IsType<JwtValidationException>(result.Exception);
        Assert.IsType<DiscoveryException>(exception.InnerException);
        Assert.Single(host.Stub.Requests);
    }

    [Fact]
    public async Task UseProviderMetadataSources_WhenTheJwtVcIssuerMetadataHoldsTheKeys_ValidatesTheToken()
    {
        await using var host = CreateJwtVcIssuerHost();
        var signingKey = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        var keySet = DiscoveryTestKeys.CreateKeySet(host.Services, signingKey);
        host.Stub.Enqueue(CreateJwtVcIssuerMetadata(Issuer, keySet));
        var token = await EncodeAsync(host, signingKey, CancellationToken.None);

        var result = await ValidateByIssuerAsync(host, token, CancellationToken.None);

        Assert.True(result.IsValid);
        var request = Assert.Single(host.Stub.Requests);
        Assert.Equal(
            "https://issuer.example/.well-known/jwt-vc-issuer",
            request.RequestUri?.OriginalString
        );
    }

    [Fact]
    public async Task UseProviderMetadataSources_WhenTheJwtVcIssuerMetadataNamesAnotherIssuer_FailsWithIssuerMismatch()
    {
        await using var host = CreateJwtVcIssuerHost();
        var signingKey = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        var keySet = DiscoveryTestKeys.CreateKeySet(host.Services, signingKey);
        host.Stub.Enqueue(CreateJwtVcIssuerMetadata("https://other.example", keySet));
        var token = await EncodeAsync(host, signingKey, CancellationToken.None);

        var result = await ValidateByIssuerAsync(host, token, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(DiscoveryFailureCodes.IssuerMismatch, result.FailureCode);
    }

    [Fact]
    public async Task UseProviderMetadataSources_WhenTheJwtVcIssuerMetadataHoldsAnotherKey_FailsWithKeyNotFound()
    {
        await using var host = CreateJwtVcIssuerHost();
        var key1 = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        var key2 = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-2");
        var keySet = DiscoveryTestKeys.CreateKeySet(host.Services, key2);
        host.Stub.Enqueue(CreateJwtVcIssuerMetadata(Issuer, keySet));
        var token = await EncodeAsync(host, key1, CancellationToken.None);

        var result = await ValidateByIssuerAsync(host, token, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.KeyNotFound, result.FailureCode);
    }

    [Fact]
    public async Task UseProviderMetadataSources_WhenTheTokenHasNoIssuer_ThrowsInvalidIssuer()
    {
        var source = CreateMetadataSource(Issuer);
        var token = new HeaderToken("""{"alg":"ES256"}""");

        var exception = await Assert.ThrowsAsync<JwtValidationException>(async () =>
            await ResolveByIssuerAsync([source.Object], token, CancellationToken.None)
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, exception.FailureCode);
    }

    [Fact]
    public async Task UseProviderMetadataSources_WhenTwoIssuersAreConfigured_AsksOnlyTheSourceOfTheTokensIssuer()
    {
        const string secondIssuer = "https://second.example";
        await using var host = new DiscoveryTestHost();
        var signingKey = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        IReadOnlyCollection<SecretKey> served = [signingKey];
        var first = CreateMetadataSource(Issuer);
        var second = CreateMetadataSource(secondIssuer);
        second
            .Setup(x => x.GetKeysAsync("key-1", It.IsAny<CancellationToken>()))
            .ReturnsAsync(served)
            .Verifiable();
        var encoded = await EncodeAsync(host, signingKey, secondIssuer, CancellationToken.None);
        var serializer = host.Services.GetRequiredService<IJoseSerializer>();
        var token = serializer.Parse(encoded);

        var keys = await ResolveByIssuerAsync(
            [first.Object, second.Object],
            token,
            CancellationToken.None
        );

        Assert.Same(signingKey, Assert.Single(keys));
    }

    [Fact]
    public async Task UseProviderMetadataSources_WhenTheCallersTokenIsCancelled_ThrowsOperationCanceled()
    {
        await using var host = new DiscoveryTestHost();
        var signingKey = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();
        var source = CreateMetadataSource(Issuer);
        source
            .Setup(x => x.GetKeysAsync("key-1", cancellation.Token))
            .ThrowsAsync(new OperationCanceledException(cancellation.Token))
            .Verifiable();
        var encoded = await EncodeAsync(host, signingKey, CancellationToken.None);
        var serializer = host.Services.GetRequiredService<IJoseSerializer>();
        var token = serializer.Parse(encoded);

        var exception = await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await ResolveByIssuerAsync([source.Object], token, cancellation.Token)
        );

        Assert.Equal(cancellation.Token, exception.CancellationToken);
    }

    #endregion

    private sealed class HeaderToken(string headerJson) : JoseToken
    {
        public override string ProtectionType => JoseProtectionTypes.Jws;

        public override JoseSerializationFormat SerializationFormat =>
            JoseSerializationFormat.Compact;

        public override JsonElement Header { get; } = JsonElement.Parse(headerJson);

        public override string ToString() => string.Empty;
    }
}
