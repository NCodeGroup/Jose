// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using NCode.Jose.Discovery.KeySets;
using NCode.Jose.Discovery.Providers;
using NCode.Jose.JsonWebKeys;
using NCode.Secrets;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.Discovery.Tests.Providers;

/// <summary>
/// Provides unit tests for the <see cref="ProviderMetadataReader"/> class.
/// </summary>
public class ProviderMetadataReaderTests : IAsyncLifetime
{
    private const string Issuer = "https://issuer.example";

    private static Uri Address { get; } =
        new("https://issuer.example/.well-known/openid-configuration");

    private ServiceProvider Services { get; }
    private JsonWebKeySetReader KeySetReader { get; }

    public ProviderMetadataReaderTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        Services = serviceCollection.BuildServiceProvider();

        var projectionCatalog = Services.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        var keyTypeCatalog = Services.GetRequiredService<ISecretKeyTypeCatalog>();
        KeySetReader = new JsonWebKeySetReader(
            projectionCatalog,
            keyTypeCatalog,
            NullLogger<JsonWebKeySetReader>.Instance
        );
    }

    /// <inheritdoc />
    public Task InitializeAsync() => Task.CompletedTask;

    /// <inheritdoc />
    public async Task DisposeAsync()
    {
        await Services.DisposeAsync();
    }

    private ProviderMetadata Read(string json) =>
        Read(json, ProviderMetadataKinds.OpenIdConfiguration);

    private ProviderMetadata Read(string json, string kind)
    {
        var document = JsonElement.Parse(json);
        return ProviderMetadataReader.Read(document, Address, Issuer, kind, KeySetReader);
    }

    /// <summary>
    /// Writes a JWT VC Issuer Metadata document whose <c>jwks</c> holds one signing key.
    /// </summary>
    /// <param name="keyId">The key identifier of the key.</param>
    /// <returns>The JSON document.</returns>
    private string CreateJwtVcIssuerDocument(string keyId)
    {
        var key = DiscoveryTestKeys.CreateSigningKey(Services, keyId);
        var keySet = DiscoveryTestKeys.CreateKeySet(Services, key);
        return $$"""{"issuer":"https://issuer.example","jwks":{{keySet}}}""";
    }

    #region Read Tests

    [Fact]
    public void Read_WhenEveryTypedMemberIsPresent_TypesEachOne()
    {
        const string json = """
            {
              "issuer": "https://issuer.example",
              "jwks_uri": "https://keys.example/jwks",
              "authorization_endpoint": "https://issuer.example/authorize",
              "token_endpoint": "https://issuer.example/token",
              "userinfo_endpoint": "https://issuer.example/userinfo",
              "registration_endpoint": "https://issuer.example/register",
              "introspection_endpoint": "https://issuer.example/introspect",
              "revocation_endpoint": "https://issuer.example/revoke",
              "end_session_endpoint": "https://issuer.example/logout",
              "pushed_authorization_request_endpoint": "https://issuer.example/par",
              "scopes_supported": ["openid", "profile"],
              "response_types_supported": ["code"],
              "response_modes_supported": ["query"],
              "grant_types_supported": ["authorization_code", "refresh_token"],
              "subject_types_supported": ["public"],
              "token_endpoint_auth_methods_supported": ["private_key_jwt"],
              "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
              "id_token_signing_alg_values_supported": ["RS256"],
              "request_object_signing_alg_values_supported": ["PS256"],
              "code_challenge_methods_supported": ["S256"],
              "dpop_signing_alg_values_supported": ["ES384"],
              "claims_supported": ["sub"]
            }
            """;

        var metadata = Read(json);

        Assert.Equal(Issuer, metadata.Issuer);
        Assert.Equal("https://keys.example/jwks", metadata.JwksUri?.OriginalString);
        Assert.Equal(
            "https://issuer.example/authorize",
            metadata.AuthorizationEndpoint?.OriginalString
        );
        Assert.Equal("https://issuer.example/token", metadata.TokenEndpoint?.OriginalString);
        Assert.Equal("https://issuer.example/userinfo", metadata.UserInfoEndpoint?.OriginalString);
        Assert.Equal(
            "https://issuer.example/register",
            metadata.RegistrationEndpoint?.OriginalString
        );
        Assert.Equal(
            "https://issuer.example/introspect",
            metadata.IntrospectionEndpoint?.OriginalString
        );
        Assert.Equal("https://issuer.example/revoke", metadata.RevocationEndpoint?.OriginalString);
        Assert.Equal("https://issuer.example/logout", metadata.EndSessionEndpoint?.OriginalString);
        Assert.Equal(
            "https://issuer.example/par",
            metadata.PushedAuthorizationRequestEndpoint?.OriginalString
        );
        Assert.Equal<string>(["openid", "profile"], Assert.NotNull(metadata.ScopesSupported));
        Assert.Equal<string>(["code"], Assert.NotNull(metadata.ResponseTypesSupported));
        Assert.Equal<string>(["query"], Assert.NotNull(metadata.ResponseModesSupported));
        Assert.Equal<string>(
            ["authorization_code", "refresh_token"],
            Assert.NotNull(metadata.GrantTypesSupported)
        );
        Assert.Equal<string>(["public"], Assert.NotNull(metadata.SubjectTypesSupported));
        Assert.Equal<string>(
            ["private_key_jwt"],
            Assert.NotNull(metadata.TokenEndpointAuthMethodsSupported)
        );
        Assert.Equal<string>(
            ["ES256"],
            Assert.NotNull(metadata.TokenEndpointAuthSigningAlgValuesSupported)
        );
        Assert.Equal<string>(["RS256"], Assert.NotNull(metadata.IdTokenSigningAlgValuesSupported));
        Assert.Equal<string>(
            ["PS256"],
            Assert.NotNull(metadata.RequestObjectSigningAlgValuesSupported)
        );
        Assert.Equal<string>(["S256"], Assert.NotNull(metadata.CodeChallengeMethodsSupported));
        Assert.Equal<string>(["ES384"], Assert.NotNull(metadata.DPoPSigningAlgValuesSupported));
        Assert.True(metadata.Document.TryGetProperty("claims_supported", out var claims));
        Assert.Equal(JsonValueKind.Array, claims.ValueKind);
    }

    [Fact]
    public void Read_WhenOnlyTheIssuerIsPresent_LeavesEveryOtherMemberNull()
    {
        var metadata = Read("""{"issuer":"https://issuer.example"}""");

        Assert.Equal(Issuer, metadata.Issuer);
        Assert.Null(metadata.JwksUri);
        Assert.Null(metadata.AuthorizationEndpoint);
        Assert.Null(metadata.TokenEndpoint);
        Assert.Null(metadata.UserInfoEndpoint);
        Assert.Null(metadata.RegistrationEndpoint);
        Assert.Null(metadata.IntrospectionEndpoint);
        Assert.Null(metadata.RevocationEndpoint);
        Assert.Null(metadata.EndSessionEndpoint);
        Assert.Null(metadata.PushedAuthorizationRequestEndpoint);
        Assert.Null(metadata.ScopesSupported);
        Assert.Null(metadata.ResponseTypesSupported);
        Assert.Null(metadata.ResponseModesSupported);
        Assert.Null(metadata.GrantTypesSupported);
        Assert.Null(metadata.SubjectTypesSupported);
        Assert.Null(metadata.TokenEndpointAuthMethodsSupported);
        Assert.Null(metadata.TokenEndpointAuthSigningAlgValuesSupported);
        Assert.Null(metadata.IdTokenSigningAlgValuesSupported);
        Assert.Null(metadata.RequestObjectSigningAlgValuesSupported);
        Assert.Null(metadata.CodeChallengeMethodsSupported);
        Assert.Null(metadata.DPoPSigningAlgValuesSupported);
    }

    [Fact]
    public void Read_WhenTheIssuerIsEscaped_ComparesTheUnescapedString()
    {
        var metadata = Read("""{"issuer":"https:\/\/issuer.example"}""");

        Assert.Equal(Issuer, metadata.Issuer);
    }

    [Fact]
    public void Read_WhenTheDocumentCarriesSignedMetadata_IgnoresIt()
    {
        var metadata = Read("""{"issuer":"https://issuer.example","signed_metadata":"a.b.c"}""");

        Assert.Equal(Issuer, metadata.Issuer);
        Assert.True(metadata.Document.TryGetProperty("signed_metadata", out _));
    }

    [Theory]
    [InlineData("https://issuer.example/")]
    [InlineData("https://ISSUER.example")]
    [InlineData("https://evil.example")]
    public void Read_WhenTheIssuerIsAnother_ThrowsIssuerMismatch(string documentIssuer)
    {
        var json = $$"""{"issuer":"{{documentIssuer}}"}""";

        var exception = Assert.Throws<DiscoveryException>(() => Read(json));

        Assert.Equal(DiscoveryFailureCodes.IssuerMismatch, exception.FailureCode);
        Assert.DoesNotContain("evil.example", exception.Message);
    }

    [Theory]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("""{"issuer":5}""")]
    [InlineData("""{"issuer":null}""")]
    public void Read_WhenTheIssuerIsMissingOrNotAString_ThrowsDocumentInvalid(string json)
    {
        var exception = Assert.Throws<DiscoveryException>(() => Read(json));

        Assert.Equal(DiscoveryFailureCodes.DocumentInvalid, exception.FailureCode);
    }

    [Theory]
    [InlineData("""{"issuer":"https://issuer.example","jwks_uri":5}""")]
    [InlineData("""{"issuer":"https://issuer.example","token_endpoint":null}""")]
    [InlineData("""{"issuer":"https://issuer.example","jwks_uri":["https://keys.example"]}""")]
    [InlineData("""{"issuer":"https://issuer.example","scopes_supported":"openid"}""")]
    [InlineData("""{"issuer":"https://issuer.example","grant_types_supported":[1]}""")]
    [InlineData("""{"issuer":"https://issuer.example","response_types_supported":null}""")]
    public void Read_WhenATypedMemberIsOfAnotherType_ThrowsDocumentInvalid(string json)
    {
        var exception = Assert.Throws<DiscoveryException>(() => Read(json));

        Assert.Equal(DiscoveryFailureCodes.DocumentInvalid, exception.FailureCode);
    }

    [Theory]
    [InlineData("http://keys.example/jwks")]
    [InlineData("/jwks")]
    [InlineData("https://user@keys.example/jwks")]
    [InlineData("https://keys.example/jwks#keys")]
    public void Read_WhenAnAddressMemberIsNotAbsoluteHttps_ThrowsAddressRefused(string jwksUri)
    {
        var json = $$"""{"issuer":"https://issuer.example","jwks_uri":"{{jwksUri}}"}""";

        var exception = Assert.Throws<DiscoveryException>(() => Read(json));

        Assert.Equal(DiscoveryFailureCodes.AddressRefused, exception.FailureCode);
        Assert.Contains("'jwks_uri'", exception.Message);
    }

    [Fact]
    public void Read_WhenLoopbackHttpIsAllowed_ReadsALoopbackHttpJwksUri()
    {
        var document = JsonElement.Parse(
            """{"issuer":"https://issuer.example","jwks_uri":"http://localhost:5000/jwks"}"""
        );

        var result = ProviderMetadataReader.Read(
            document,
            Address,
            Issuer,
            ProviderMetadataKinds.OpenIdConfiguration,
            KeySetReader,
            allowLoopbackHttp: true
        );

        Assert.Equal("http://localhost:5000/jwks", result.JwksUri?.OriginalString);
    }

    [Theory]
    [InlineData("http://keys.example/jwks")]
    [InlineData("http://10.0.0.1/jwks")]
    public void Read_WhenLoopbackHttpIsAllowedAndTheHostIsNotLoopback_ThrowsAddressRefused(
        string jwksUri
    )
    {
        var document = JsonElement.Parse(
            $$"""{"issuer":"https://issuer.example","jwks_uri":"{{jwksUri}}"}"""
        );

        var exception = Assert.Throws<DiscoveryException>(() =>
            ProviderMetadataReader.Read(
                document,
                Address,
                Issuer,
                ProviderMetadataKinds.OpenIdConfiguration,
                KeySetReader,
                allowLoopbackHttp: true
            )
        );

        Assert.Equal(DiscoveryFailureCodes.AddressRefused, exception.FailureCode);
    }

    [Fact]
    public void Read_WhenTheKindIsJwtVcIssuer_ReadsTheKeysOfItsJwks()
    {
        var json = CreateJwtVcIssuerDocument("key-1");

        var metadata = Read(json, ProviderMetadataKinds.JwtVcIssuer);

        var jwks = metadata.Jwks;
        Assert.NotNull(jwks);
        var key = Assert.Single(jwks);
        Assert.Equal("key-1", key.Metadata.KeyId);
        Assert.Null(metadata.JwksUri);
    }

    [Fact]
    public void Read_WhenTheKindIsJwtVcIssuerAndTheDocumentNamesAJwksUri_LeavesJwksNull()
    {
        const string json =
            """{"issuer":"https://issuer.example","jwks_uri":"https://keys.example/jwks"}""";

        var metadata = Read(json, ProviderMetadataKinds.JwtVcIssuer);

        Assert.Null(metadata.Jwks);
        Assert.Equal("https://keys.example/jwks", metadata.JwksUri?.OriginalString);
    }

    [Theory]
    [InlineData("""{"issuer":"https://issuer.example"}""")]
    [InlineData(
        """{"issuer":"https://issuer.example","jwks_uri":"https://keys.example/jwks","jwks":{"keys":[]}}"""
    )]
    [InlineData("""{"issuer":"https://issuer.example","jwks":42}""")]
    [InlineData("""{"issuer":"https://issuer.example","jwks":{"keys":{}}}""")]
    public void Read_WhenAJwtVcIssuerDocumentHoldsNoSingleKeySet_ThrowsDocumentInvalid(string json)
    {
        var exception = Assert.Throws<DiscoveryException>(() =>
            Read(json, ProviderMetadataKinds.JwtVcIssuer)
        );

        Assert.Equal(DiscoveryFailureCodes.DocumentInvalid, exception.FailureCode);
    }

    [Fact]
    public void Read_WhenAJwtVcIssuerJwksCarriesAPrivateMember_ThrowsPrivateKeyRefused()
    {
        var json = CreateJwtVcIssuerDocument("key-1")
            .Replace("\"kty\":", "\"d\":\"AAAA\",\"kty\":");

        var exception = Assert.Throws<DiscoveryException>(() =>
            Read(json, ProviderMetadataKinds.JwtVcIssuer)
        );

        Assert.Equal(DiscoveryFailureCodes.PrivateKeyRefused, exception.FailureCode);
    }

    [Fact]
    public void Read_WhenTheKindIsOpenIdConfiguration_LeavesJwksNull()
    {
        var json = CreateJwtVcIssuerDocument("key-1");

        var metadata = Read(json, ProviderMetadataKinds.OpenIdConfiguration);

        Assert.Null(metadata.Jwks);
    }

    #endregion
}
