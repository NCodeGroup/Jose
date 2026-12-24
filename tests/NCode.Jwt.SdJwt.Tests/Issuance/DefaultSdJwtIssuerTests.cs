// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose.JsonWebKeys;
using NCode.Jose.StatusLists;
using NCode.Jwk;
using NCode.Jwt.SdJwt.Digests;
using NCode.Jwt.SdJwt.Issuance;
using NCode.Jwt.SdJwt.Profiles;
using NCode.Jwt.SdJwt.Tests.ContributedKeyTypes;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.SdJwt.Tests.Issuance;

public sealed class DefaultSdJwtIssuerTests : IAsyncLifetime
{
    private const string ClaimsJson = """
        {
          "iss": "https://issuer.example",
          "given_name": "John",
          "family_name": "Doe",
          "address": { "street_address": "123 Main St", "country": "US" },
          "nationalities": ["US", "DE"],
          "verified": null
        }
        """;

    /// <summary>
    /// The URI of the status list that the tests' credentials reference.
    /// </summary>
    private const string StatusListUri = "https://issuer.example/statuslists/1";

    private SdJwtTestHost Host { get; } = new();

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync() => await Host.DisposeAsync();

    private static JsonElement Claims => JsonElement.Parse(ClaimsJson);

    private SdJwtIssuanceParameters CreateParameters(params IEnumerable<string> disclosablePaths) =>
        new()
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = Claims,
            DisclosablePaths = [.. disclosablePaths],
        };

    private ValueTask<JsonElement> DecodeIssuerPayloadAsync(
        SelectiveDisclosureJwt sdJwt,
        CancellationToken cancellationToken
    ) => Host.DecodePayloadAsync(sdJwt.IssuerSignedJwt, Host.IssuerKey, cancellationToken);

    private static string[] ReadDigests(JsonElement obj) =>
        [.. obj.GetProperty("_sd").EnumerateArray().Select(x => x.GetString() ?? string.Empty)];

    // Registers the XKP projection without the XKP key type, so a holder key of that type has a projection but no
    // descriptor.
    private static void AddXkpProjectionOnly(IServiceCollection serviceCollection) =>
        serviceCollection.AddSingleton<IJsonWebKeyProjection, XkpJsonWebKeyProjection>();

    #region IssueAsync Tests

    [Fact]
    public async Task IssueAsync_WhenTheCallersPathsChangeAfterTheParametersAreBuilt_DisclosesThePathsItWasGiven()
    {
        List<string> paths = ["/given_name"];
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = Claims,
            DisclosablePaths = paths,
        };
        paths.Add("/missing");

        var sdJwt = await Host.Issuer.IssueAsync(options, CancellationToken.None);

        Assert.Equal("given_name", Assert.Single(sdJwt.Disclosures).ClaimName);
    }

    [Fact]
    public async Task IssueAsync_WithDisclosableMembers_MovesThemIntoSaltedDisclosures()
    {
        var sdJwt = await Host.Issuer.IssueAsync(
            CreateParameters("/given_name", "/family_name"),
            CancellationToken.None
        );

        var payload = await DecodeIssuerPayloadAsync(sdJwt, CancellationToken.None);
        Assert.False(payload.TryGetProperty("given_name", out _));
        Assert.False(payload.TryGetProperty("family_name", out _));
        Assert.Equal("https://issuer.example", payload.GetProperty("iss").GetString());
        Assert.Equal("sha-256", payload.GetProperty("_sd_alg").GetString());

        Assert.Equal(2, sdJwt.Disclosures.Length);
        var byName = sdJwt.Disclosures.ToDictionary(
            x => x.ClaimName ?? string.Empty,
            StringComparer.Ordinal
        );
        Assert.Equal("John", byName["given_name"].Value.GetString());
        Assert.Equal("Doe", byName["family_name"].Value.GetString());
        Assert.NotEqual(byName["given_name"].Salt, byName["family_name"].Salt);
        Assert.All(sdJwt.Disclosures, x => Assert.Equal(22, x.Salt.Length));

        var digests = ReadDigests(payload);
        Assert.Equal(digests.Order(StringComparer.Ordinal), digests);
        Assert.Equal(
            sdJwt
                .Disclosures.Select(x => x.ComputeDigest(SdJwtDigestAlgorithms.Sha256))
                .Order(StringComparer.Ordinal),
            digests
        );
        Assert.Null(sdJwt.KeyBindingJwt);
        Assert.EndsWith("~", sdJwt.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task IssueAsync_WithNestedPath_PutsTheInnerDigestInTheOuterDisclosure()
    {
        var sdJwt = await Host.Issuer.IssueAsync(
            CreateParameters("/address", "/address/street_address"),
            CancellationToken.None
        );

        var payload = await DecodeIssuerPayloadAsync(sdJwt, CancellationToken.None);
        Assert.False(payload.TryGetProperty("address", out _));
        Assert.Single(ReadDigests(payload));

        var address = Assert.Single(sdJwt.Disclosures, x => x.ClaimName == "address");
        var street = Assert.Single(sdJwt.Disclosures, x => x.ClaimName == "street_address");
        Assert.Equal("US", address.Value.GetProperty("country").GetString());
        Assert.False(address.Value.TryGetProperty("street_address", out _));
        Assert.Equal(
            [street.ComputeDigest(SdJwtDigestAlgorithms.Sha256)],
            ReadDigests(address.Value)
        );
        Assert.False(address.Value.TryGetProperty("_sd_alg", out _));
    }

    [Fact]
    public async Task IssueAsync_WithArrayElement_WritesAPlaceholderInPlace()
    {
        var sdJwt = await Host.Issuer.IssueAsync(
            CreateParameters("/nationalities/1"),
            CancellationToken.None
        );

        var payload = await DecodeIssuerPayloadAsync(sdJwt, CancellationToken.None);
        var nationalities = payload.GetProperty("nationalities");
        Assert.Equal(2, nationalities.GetArrayLength());
        Assert.Equal("US", nationalities[0].GetString());
        var placeholder = nationalities[1];
        Assert.Single(placeholder.EnumerateObject());

        var disclosure = Assert.Single(sdJwt.Disclosures);
        Assert.True(disclosure.IsArrayElement);
        Assert.Equal("DE", disclosure.Value.GetString());
        Assert.Equal(
            disclosure.ComputeDigest(SdJwtDigestAlgorithms.Sha256),
            placeholder.GetProperty("...").GetString()
        );
        Assert.False(payload.TryGetProperty("_sd", out _));
    }

    [Fact]
    public async Task IssueAsync_WithDecoys_AddsDigestsThatMatchNoDisclosure()
    {
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = Claims,
            DisclosablePaths = ["/given_name", "/nationalities/0"],
            DecoyDigestCount = 3,
        };

        var sdJwt = await Host.Issuer.IssueAsync(options, CancellationToken.None);

        var payload = await DecodeIssuerPayloadAsync(sdJwt, CancellationToken.None);
        Assert.Equal(4, ReadDigests(payload).Length);
        Assert.Equal(5, payload.GetProperty("nationalities").GetArrayLength());
        Assert.Equal(2, sdJwt.Disclosures.Length);
        Assert.Equal(
            4,
            payload
                .GetProperty("nationalities")
                .EnumerateArray()
                .Count(x => x.ValueKind == JsonValueKind.Object)
        );
    }

    [Fact]
    public async Task IssueAsync_WithoutDecoysOnAnUndisclosedArray_LeavesTheArrayAlone()
    {
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = Claims,
            DisclosablePaths = ["/given_name"],
            DecoyDigestCount = 2,
        };

        var sdJwt = await Host.Issuer.IssueAsync(options, CancellationToken.None);

        var payload = await DecodeIssuerPayloadAsync(sdJwt, CancellationToken.None);
        Assert.Equal(2, payload.GetProperty("nationalities").GetArrayLength());
        Assert.Equal(3, ReadDigests(payload).Length);
    }

    [Fact]
    public async Task IssueAsync_WithNullValue_DisclosesNull()
    {
        var sdJwt = await Host.Issuer.IssueAsync(
            CreateParameters("/verified"),
            CancellationToken.None
        );

        var disclosure = Assert.Single(sdJwt.Disclosures);
        Assert.Equal("verified", disclosure.ClaimName);
        Assert.Equal(JsonValueKind.Null, disclosure.Value.ValueKind);
        Assert.Equal(JsonValueKind.Null, Disclosure.Parse(disclosure.Encoded).Value.ValueKind);
    }

    [Fact]
    public async Task IssueAsync_WithEscapedPointer_FindsTheMember()
    {
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = JsonElement.Parse("""{"a/b":1,"c~d":2}"""),
            DisclosablePaths = ["/a~1b", "/c~0d"],
        };

        var sdJwt = await Host.Issuer.IssueAsync(options, CancellationToken.None);

        Assert.Equal(
            ["a/b", "c~d"],
            sdJwt.Disclosures.Select(x => x.ClaimName).Order(StringComparer.Ordinal)
        );
    }

    [Fact]
    public async Task IssueAsync_WithoutDisclosablePaths_WritesNoSdAlg()
    {
        var sdJwt = await Host.Issuer.IssueAsync(CreateParameters(), CancellationToken.None);

        var payload = await DecodeIssuerPayloadAsync(sdJwt, CancellationToken.None);
        Assert.False(payload.TryGetProperty("_sd_alg", out _));
        Assert.False(payload.TryGetProperty("_sd", out _));
        Assert.Empty(sdJwt.Disclosures);
        Assert.Equal(
            "JWT",
            Host.JoseSerializer.Parse(sdJwt.IssuerSignedJwt).Header.GetProperty("typ").GetString()
        );
    }

    [Fact]
    public async Task IssueAsync_WithHolderKey_WritesCnfJwkWithPublicMembersOnly()
    {
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = Claims,
            HolderKey = Host.HolderJwk,
        };

        var sdJwt = await Host.Issuer.IssueAsync(options, CancellationToken.None);

        var cnf = (await DecodeIssuerPayloadAsync(sdJwt, CancellationToken.None)).GetProperty(
            "cnf"
        );
        var jwk = new JsonWebKey(cnf.GetProperty("jwk"));
        Assert.Equal("EC", jwk.KeyType);
        Assert.Equal(SdJwtTestHost.HolderKeyId, jwk.KeyId);
    }

    [Fact]
    public async Task IssueAsync_WithAnotherDigestAlgorithm_WritesItsName()
    {
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = Claims,
            DisclosablePaths = ["/given_name"],
            DigestAlgorithm = SdJwtDigestAlgorithms.Sha512Name,
        };

        var sdJwt = await Host.Issuer.IssueAsync(options, CancellationToken.None);

        var payload = await DecodeIssuerPayloadAsync(sdJwt, CancellationToken.None);
        Assert.Equal("sha-512", payload.GetProperty("_sd_alg").GetString());
        var disclosure = Assert.Single(sdJwt.Disclosures);
        Assert.Equal(
            [disclosure.ComputeDigest(SdJwtDigestAlgorithms.Sha512)],
            ReadDigests(payload)
        );
    }

    [Fact]
    public async Task IssueAsync_WithProfile_TypesTheJwtAndKeepsProtectedClaims()
    {
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = JsonElement.Parse(
                """{"iss":"https://issuer.example","vct":"https://credentials.example/id","sub":"x"}"""
            ),
            DisclosablePaths = ["/sub"],
            Profile = SdJwtProfiles.SdJwtVc,
        };

        var sdJwt = await Host.Issuer.IssueAsync(options, CancellationToken.None);

        var header = Host.JoseSerializer.Parse(sdJwt.IssuerSignedJwt).Header;
        Assert.Equal("dc+sd-jwt", header.GetProperty("typ").GetString());
        Assert.Equal("sub", Assert.Single(sdJwt.Disclosures).ClaimName);
    }

    [Fact]
    public async Task IssueAsync_WithProfileAndProtectedPath_Throws()
    {
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = JsonElement.Parse("""{"iss":"https://issuer.example","vct":"t"}"""),
            DisclosablePaths = ["/iss"],
            Profile = SdJwtProfiles.SdJwtVc,
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        Assert.Contains(
            "never selectively disclosable",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task IssueAsync_WithProfileAndAPathBeneathAProtectedClaim_Throws()
    {
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = JsonElement.Parse(
                """{"iss":"https://issuer.example","vct":"t","status":{"status_list":{"idx":0,"uri":"u"}}}"""
            ),
            DisclosablePaths = ["/status/status_list"],
            Profile = SdJwtProfiles.SdJwtVc,
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        Assert.Contains("'status'", exception.Message, StringComparison.Ordinal);
        Assert.Contains("SD-JWT VC", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("/iss")]
    [InlineData("/exp")]
    [InlineData("/nbf")]
    [InlineData("/cnf")]
    [InlineData("/cnf/jwk")]
    [InlineData("/exp/0")]
    public async Task IssueAsync_WithoutProfileAndAFormatProtectedPath_Throws(string path)
    {
        // The verifier judges these claims on the issuer-signed payload before it resolves a disclosure, so an SD-JWT
        // that disclosed one would never verify.
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = JsonElement.Parse(
                """{"iss":"https://issuer.example","exp":[1],"nbf":1,"cnf":{"jwk":{}}}"""
            ),
            DisclosablePaths = [path],
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        Assert.Contains(
            "never selectively disclosable",
            exception.Message,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain("profile", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task IssueAsync_WithALargerSaltSize_SizesEverySaltByTheOption()
    {
        await using var host = new SdJwtTestHost(options => options.SaltSizeBytes = 32);
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = host.IssuerCredentials,
            Claims = Claims,
            DisclosablePaths = ["/given_name", "/family_name", "/nationalities/0"],
            DecoyDigestCount = 1,
        };

        var sdJwt = await host.Issuer.IssueAsync(options, CancellationToken.None);

        Assert.Equal(3, sdJwt.Disclosures.Length);
        Assert.All(sdJwt.Disclosures, x =>
        {
            Assert.Equal(43, x.Salt.Length);
            Assert.Equal(
                32,
                BinaryTextEncoding.DecodeToArray(x.Salt, BinaryTextFormat.Base64UrlStrict).Length
            );
        });
        Assert.Equal(
            3,
            sdJwt.Disclosures.Select(x => x.Salt).Distinct(StringComparer.Ordinal).Count()
        );
    }

    [Fact]
    public async Task IssueAsync_WithProfileAndMissingRequiredClaim_Throws()
    {
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = JsonElement.Parse("""{"iss":"https://issuer.example","vct":""}"""),
            Profile = SdJwtProfiles.SdJwtVc,
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        Assert.Contains("'vct'", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("given_name", "JSON Pointer")]
    [InlineData("", "JSON Pointer")]
    [InlineData("/missing", "names no claim")]
    [InlineData("/nationalities/01", "names no claim")]
    [InlineData("/nationalities/2", "names no claim")]
    [InlineData("/address/zip", "names no claim")]
    public async Task IssueAsync_WithUnusablePath_Throws(string path, string reason)
    {
        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Host.Issuer.IssueAsync(CreateParameters(path), CancellationToken.None)
        );

        Assert.Contains(reason, exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task IssueAsync_WithRepeatedPath_Throws()
    {
        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Host.Issuer.IssueAsync(
                CreateParameters("/given_name", "/given_name"),
                CancellationToken.None
            )
        );

        Assert.Contains("more than once", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""{"_sd":[]}""")]
    [InlineData("""{"a":{"_sd_alg":"sha-256"}}""")]
    [InlineData("""{"a":[{"...":"x"}]}""")]
    public async Task IssueAsync_WithReservedName_Throws(string claimsJson)
    {
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = JsonElement.Parse(claimsJson),
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        Assert.Contains("reserved", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task IssueAsync_WhenClaimsAreNotAnObject_Throws()
    {
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = JsonElement.Parse("[]"),
        };

        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Host.Issuer.IssueAsync(options, CancellationToken.None)
        );
    }

    [Fact]
    public async Task IssueAsync_WhenDigestAlgorithmIsUnregistered_Throws()
    {
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = Claims,
            DigestAlgorithm = "sha-1",
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        Assert.Contains("sha-1", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task IssueAsync_WhenSigningKeyIsSymmetric_Throws()
    {
        var secretKeyFactory = Host.ServiceProvider.GetRequiredService<ISecretKeyFactory>();
        var symmetricKey = secretKeyFactory.CreateSymmetric(
            new KeyMetadata { KeyId = "hmac" },
            new byte[32]
        );
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.CreateCredentials(symmetricKey, "HS256"),
            Claims = Claims,
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        Assert.Contains("asymmetric", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task IssueAsync_WhenHolderKeyIsSymmetric_Throws()
    {
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = Claims,
            HolderKey = JsonWebKey.Parse("""{"kty":"oct","kid":"h"}"""),
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        Assert.Contains("asymmetric", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task IssueAsync_WhenHolderKeyTypeIsUnregistered_Throws()
    {
        // A key the registered types cannot read is screened by no type's JWK rules, so it is refused outright.
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = Claims,
            HolderKey = JsonWebKey.Parse("""{"kty":"XKP","pub":"AA"}"""),
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        Assert.Contains("'XKP'", exception.Message, StringComparison.Ordinal);
        Assert.Contains("not registered", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task IssueAsync_WhenHolderKeyTypeHasAProjectionButNoDescriptor_Throws()
    {
        await using var host = new SdJwtTestHost(configureServices: AddXkpProjectionOnly);
        var projections = host.ServiceProvider.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        Assert.True(projections.TryGetByJwkKeyType("XKP", out _));
        var holderKey = JsonWebKey.Parse("""{"kty":"XKP","pub":"AQID"}""");
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = host.IssuerCredentials,
            Claims = Claims,
            HolderKey = holderKey,
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.StartsWith(
            "The holder key type 'XKP' is not registered.",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task IssueAsync_WhenContributedHolderKeyCarriesItsPrivateMember_Throws()
    {
        await using var host = new SdJwtTestHost(configureServices: SdJwtTestHost.AddXkpKeyType);
        // Read without the XKP type's rules, 'sk' is not private: only those rules can refuse the key.
        var holderKey = JsonWebKey.Parse("""{"kty":"XKP","pub":"AQID","sk":"BAUG"}""");
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = host.IssuerCredentials,
            Claims = Claims,
            HolderKey = holderKey,
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.StartsWith(
            "The holder key must carry only public members.",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task IssueAsync_WhenContributedHolderKeyIsPublic_WritesItIntoCnf()
    {
        await using var host = new SdJwtTestHost(configureServices: SdJwtTestHost.AddXkpKeyType);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var publicKey = BinaryTextEncoding.EncodeToString(
            ecdsa.ExportSubjectPublicKeyInfo(),
            BinaryTextFormat.Base64UrlStrict
        );
        var holderKey = JsonWebKey.Parse($$"""{"kty":"XKP","pub":"{{publicKey}}"}""");
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = host.IssuerCredentials,
            Claims = Claims,
            HolderKey = holderKey,
        };

        var sdJwt = await host.Issuer.IssueAsync(options, CancellationToken.None);

        var payload = await host.DecodePayloadAsync(
            sdJwt.IssuerSignedJwt,
            host.IssuerKey,
            CancellationToken.None
        );
        var jwk = payload.GetProperty("cnf").GetProperty("jwk");
        Assert.Equal(publicKey, jwk.GetProperty("pub").GetString());
    }

    [Fact]
    public async Task IssueAsync_WhenContributedHolderKeyIsNotAValidPublicKey_Throws()
    {
        await using var host = new SdJwtTestHost(configureServices: SdJwtTestHost.AddXkpKeyType);
        var holderKey = JsonWebKey.Parse("""{"kty":"XKP","pub":"AQID"}""");
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = host.IssuerCredentials,
            Claims = Claims,
            HolderKey = holderKey,
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        Assert.StartsWith(
            "The holder key is not a valid public key.",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task IssueAsync_WhenClaimsCarryCnfAndAHolderKeyIsGiven_Throws()
    {
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = JsonElement.Parse("""{"cnf":{}}"""),
            HolderKey = Host.HolderJwk,
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        Assert.Contains("'cnf'", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task IssueAsync_WhenDecoyCountIsNegative_Throws()
    {
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = Claims,
            DecoyDigestCount = -1,
        };

        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Host.Issuer.IssueAsync(options, CancellationToken.None)
        );
    }

    [Fact]
    public async Task IssueAsync_WhenOverTheDisclosureLimit_Throws()
    {
        await using var host = new SdJwtTestHost(options => options.MaxDisclosureCount = 1);
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = host.IssuerCredentials,
            Claims = Claims,
            DisclosablePaths = ["/given_name", "/family_name"],
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        Assert.Contains("limit", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task IssueAsync_WithProfileAndAPathToARequiredClaimItDoesNotListAsProtected_Throws()
    {
        // The verifier judges a required claim on the issuer-signed payload before it resolves a disclosure, so an
        // SD-JWT that disclosed one would never verify under the same profile.
        var profile = new SdJwtProfile("test", "test+sd-jwt", ["sub"], []);
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = JsonElement.Parse("""{"iss":"https://issuer.example","sub":"x"}"""),
            DisclosablePaths = ["/sub"],
            Profile = profile,
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        Assert.Contains("'sub'", exception.Message, StringComparison.Ordinal);
        Assert.Contains("'test' profile", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""{"a":{"b":{"c":1}}}""")]
    [InlineData("""{"a":[[1]]}""")]
    public async Task IssueAsync_WhenClaimsNestDeeperThanTheLimit_Throws(string claimsJson)
    {
        await using var host = new SdJwtTestHost(options => options.MaxNestingDepth = 1);
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = host.IssuerCredentials,
            Claims = JsonElement.Parse(claimsJson),
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        Assert.Contains(
            "nest deeper than the limit of 1",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task IssueAsync_WhenClaimsNestToTheLimit_Issues()
    {
        // The limit counts the nesting of the resolved claims, so an SD-JWT the issuer makes within it verifies.
        await using var host = new SdJwtTestHost(options => options.MaxNestingDepth = 1);
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = host.IssuerCredentials,
            Claims = JsonElement.Parse("""{"a":{"b":1},"c":[1]}"""),
            DisclosablePaths = ["/a/b", "/c/0"],
        };

        var sdJwt = await host.Issuer.IssueAsync(options, CancellationToken.None);

        Assert.Equal(2, sdJwt.Disclosures.Length);
        Assert.Equal(2, host.Holder.ResolveDisclosures(sdJwt).Count);
    }

    [Fact]
    public async Task IssueAsync_WhenClaimsRepeatAMemberName_Throws()
    {
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = JsonElement.Parse("""{"a":1,"a":2}"""),
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        Assert.Contains("repeat", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task IssueAsync_WithAStatusListReference_WritesTheStatusClaimToThePayload()
    {
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = Claims,
            DisclosablePaths = ["/given_name"],
            StatusListReference = new StatusListReference(7, StatusListUri),
        };

        var sdJwt = await Host.Issuer.IssueAsync(options, CancellationToken.None);

        var payload = await DecodeIssuerPayloadAsync(sdJwt, CancellationToken.None);
        var status = payload.GetProperty("status").GetRawText();
        Assert.Equal(
            """{"status_list":{"idx":7,"uri":"https://issuer.example/statuslists/1"}}""",
            status
        );
        Assert.DoesNotContain(sdJwt.Disclosures, x => x.ClaimName == "status");
    }

    [Fact]
    public async Task IssueAsync_WithoutAStatusListReference_WritesNoStatusClaim()
    {
        var sdJwt = await Host.Issuer.IssueAsync(CreateParameters(), CancellationToken.None);

        var payload = await DecodeIssuerPayloadAsync(sdJwt, CancellationToken.None);
        Assert.False(payload.TryGetProperty("status", out _));
    }

    [Fact]
    public async Task IssueAsync_WithAStatusListReferenceAndAStatusClaim_Throws()
    {
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = JsonElement.Parse("""{"status":{"status_list":{"idx":1,"uri":"x"}}}"""),
            StatusListReference = new StatusListReference(7, StatusListUri),
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.Contains(
            "from StatusListReference or from Claims",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData("/status")]
    [InlineData("/status/status_list")]
    public async Task IssueAsync_WithAStatusListReferenceAndAStatusPath_Throws(string path)
    {
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = Host.IssuerCredentials,
            Claims = Claims,
            DisclosablePaths = [path],
            StatusListReference = new StatusListReference(7, StatusListUri),
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.Contains("names the status claim", exception.Message, StringComparison.Ordinal);
    }

    #endregion
}
