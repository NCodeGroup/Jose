// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt;
using NCode.Cwt.Issuance;
using NCode.Cwt.StatusLists;
using NCode.Cwt.Validation;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Discovery;
using NCode.Jose.StatusLists;
using NCode.Jwt;
using NCode.Jwt.Issuance;
using NCode.Jwt.Profiles;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Site.Guides;

public class TokenStatusListsSamples
{
    private const string ListUri = "https://issuer.example/statuslists/1";

    private static ServiceProvider CreateProvider()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        return services.BuildServiceProvider();
    }

    private static (SecretKey Key, JoseSigningCredentials Credentials) CreateSigning(
        ServiceProvider provider
    )
    {
        var keyBytes = RandomNumberGenerator.GetBytes(32);
        var key = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(new KeyMetadata { KeyId = "hmac-1" }, keyBytes);
        var algorithms = provider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        if (!algorithms.TryGetSignatureAlgorithm("HS256", out var hs256))
            Assert.Fail("HS256 is not registered.");
        return (key, new JoseSigningCredentials(key, hs256));
    }

    private static TokenStatusList CreateList()
    {
        var list = new TokenStatusList(2);
        list.Add(TokenStatuses.Valid);
        list.Add(TokenStatuses.Suspended);
        return list;
    }

    private static ValueTask<string> IssueListTokenAsync(
        ServiceProvider provider,
        JoseSigningCredentials credentials,
        TokenStatusList list,
        CancellationToken cancellationToken
    )
    {
        var now = TimeProvider.System.GetUtcNow();
        var builder = new StatusListTokenBuilder(
            credentials,
            "https://issuer.example",
            ListUri,
            list,
            now.AddHours(1)
        );
        return provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(builder.Build(), cancellationToken);
    }

    private static ValueTask<string> IssueReferencingTokenAsync(
        ServiceProvider provider,
        JoseSigningCredentials credentials,
        long index,
        CancellationToken cancellationToken
    )
    {
        var now = TimeProvider.System.GetUtcNow();
        var parameters = new JwtIssuanceParameters
        {
            SigningCredentials = credentials,
            Issuer = "https://issuer.example",
            IssuedAt = now,
            Expires = now.AddMinutes(5),
            StatusListReference = new StatusListReference(index, ListUri),
        };
        return provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(parameters, cancellationToken);
    }

    /// <summary>
    /// Issues a CWT status list token and a CWT whose <c>status</c> claim names the entry at index 1 of its list.
    /// </summary>
    /// <param name="provider">The service provider that holds the CWT libraries.</param>
    /// <param name="signingKey">The key that signs both tokens.</param>
    /// <param name="cancellationToken">A token that cancels the issuance.</param>
    /// <returns>The status list token and the token that references it.</returns>
    private static async ValueTask<(byte[] ListToken, byte[] Token)> IssueCwtTokensAsync(
        ServiceProvider provider,
        SecretKey signingKey,
        CancellationToken cancellationToken
    )
    {
        var credentials = new CoseCredentials(signingKey, CoseAlgorithms.Es256);
        var expiresAt = TimeProvider.System.GetUtcNow().AddHours(1);
        var listToken = await provider
            .GetRequiredService<ICwtStatusListTokenService>()
            .IssueAsync(
                new CwtStatusListTokenParameters
                {
                    Credentials = credentials,
                    Issuer = "https://issuer.example",
                    Uri = ListUri,
                    StatusList = CreateList(),
                    ExpiresAt = expiresAt,
                },
                cancellationToken
            );

        var token = await provider
            .GetRequiredService<ICwtIssuer>()
            .IssueAsync(
                new CwtIssuanceParameters
                {
                    Credentials = credentials,
                    Issuer = "https://issuer.example",
                    ExpiresAt = expiresAt,
                    StatusListReference = new StatusListReference(1, ListUri),
                },
                cancellationToken
            );
        return (listToken, token);
    }

    private sealed class MyStatusListResolver(IReadOnlyDictionary<string, byte[]> tokens)
        : IStatusListTokenResolver
    {
        public ValueTask<ReadOnlyMemory<byte>> ResolveAsync(
            string uri,
            string mediaType,
            CancellationToken cancellationToken
        )
        {
            if (!tokens.TryGetValue(uri, out var token))
                throw new InvalidOperationException(
                    $"No status list token is known for {uri}."
                );

            return ValueTask.FromResult(new ReadOnlyMemory<byte>(token));
        }
    }

    [Fact]
    public void SiteStatusListBuildSample_Runs()
    {
        // begin-snippet: SiteStatusListBuild
        var list = new TokenStatusList(2);
        var first = list.Add(TokenStatuses.Valid);
        var second = list.Add(TokenStatuses.Valid);
        list.SetStatus(1, TokenStatuses.Suspended);

        var status = list.GetStatus(second);
        // end-snippet

        Assert.Equal(0, first);
        Assert.Equal(TokenStatuses.Suspended, status);
    }

    [Fact]
    public async Task SiteStatusListTokenIssueSample_Runs()
    {
        await using var provider = CreateProvider();
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var (_, credentials) = CreateSigning(provider);
        var list = CreateList();
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteStatusListTokenIssue
        var now = TimeProvider.System.GetUtcNow();
        var builder = new StatusListTokenBuilder(
            credentials,
            issuer: "https://issuer.example",
            uri: "https://issuer.example/statuslists/1",
            statusList: list,
            expires: now.AddHours(1)
        )
        {
            TimeToLive = TimeSpan.FromMinutes(5),
        };
        var token = await jwtIssuer.IssueAsync(builder.Build(), cancellationToken);
        // end-snippet

        var parts = token.Split('.');

        Assert.Equal(3, parts.Length);
    }

    [Fact]
    public async Task SiteStatusReferenceIssueSample_Runs()
    {
        await using var provider = CreateProvider();
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var (_, credentials) = CreateSigning(provider);
        var list = new TokenStatusList(1);
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteStatusReferenceIssue
        var index = list.Add(TokenStatuses.Valid);
        var now = TimeProvider.System.GetUtcNow();
        var parameters = new JwtIssuanceParameters
        {
            SigningCredentials = credentials,
            Issuer = "https://issuer.example",
            Expires = now.AddMinutes(5),
            StatusListReference = new StatusListReference(
                index,
                "https://issuer.example/statuslists/1"
            ),
        };
        var token = await jwtIssuer.IssueAsync(parameters, cancellationToken);
        // end-snippet

        var parts = token.Split('.');

        Assert.Equal(3, parts.Length);
    }

    [Fact]
    public async Task SiteStatusListTokenReadSample_Runs()
    {
        await using var provider = CreateProvider();
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueListTokenAsync(
            provider,
            credentials,
            CreateList(),
            CancellationToken.None
        );
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteStatusListTokenRead
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([key])
            .ValidateStatusListToken("https://issuer.example");

        var reader = provider.GetRequiredService<IJwtStatusListTokenReader>();
        var statusListToken = await reader.ReadAsync(
            token,
            uri: "https://issuer.example/statuslists/1",
            parameters,
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            cancellationToken
        );

        var status = statusListToken.StatusList.GetStatus(1);
        // end-snippet

        Assert.Equal(TokenStatuses.Suspended, status);
    }

    [Fact]
    public async Task SiteTokenStatusCheckSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (key, credentials) = CreateSigning(provider);
        var listToken = await IssueListTokenAsync(
            provider,
            credentials,
            CreateList(),
            CancellationToken.None
        );
        var statusListTokens = new Dictionary<string, byte[]>
        {
            [ListUri] = SecureEncoding.UTF8.GetBytes(listToken),
        };
        var token = await IssueReferencingTokenAsync(
            provider,
            credentials,
            1,
            CancellationToken.None
        );
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteTokenStatusCheck
        var resolver = new MyStatusListResolver(statusListTokens);
        var listParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([key])
            .ValidateStatusListToken("https://issuer.example");

        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([key])
            .ValidateIssuer("https://issuer.example")
            .ValidateTokenLifetime()
            .ValidateTokenStatus(resolver, listParameters);

        var result = await validator.ValidateAsync(token, parameters, cancellationToken);
        var refusedAsSuspended =
            !result.IsValid
            && result.FailureCode == JwtValidationFailureCodes.TokenSuspended;
        // end-snippet

        Assert.True(refusedAsSuspended);
    }

    [Fact]
    public async Task SiteStatusListHttpResolverSample_Runs()
    {
        await using var keyProvider = CreateProvider();
        var (key, _) = CreateSigning(keyProvider);
        var listParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([key])
            .ValidateStatusListToken("https://issuer.example");
        var services = new ServiceCollection();

        // begin-snippet: SiteStatusListHttpResolver
        services
            .AddSecretsLibrary()
            .AddJoseLibrary()
            .AddDiscoveryLibrary()
            .AddStatusListTokenResolver(options =>
                options.MaximumLifetime = TimeSpan.FromMinutes(15)
            );
        await using var provider = services.BuildServiceProvider();

        var resolver = provider.GetRequiredService<IStatusListTokenResolver>();
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([key])
            .ValidateIssuer("https://issuer.example")
            .ValidateTokenStatus(resolver, listParameters);
        // end-snippet

        var requirement = Assert.Single(
            parameters.Requirements.OfType<TokenStatusRequirement>()
        );
        Assert.Same(resolver, requirement.Resolver);
    }

    [Fact]
    public async Task SiteStatusListCwtSample_Runs()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddCoseLibrary().AddCwtLibrary();
        await using var provider = services.BuildServiceProvider();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var list = CreateList();
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteStatusListCwt
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signingKey = keyFactory.CreateEcc(new KeyMetadata { KeyId = "ec-1" }, ecdsa);
        var verificationKey = keyFactory.CreateEccPublicKey(
            new KeyMetadata { KeyId = "ec-1" },
            ecdsa
        );

        var service = provider.GetRequiredService<ICwtStatusListTokenService>();
        var token = await service.IssueAsync(
            new CwtStatusListTokenParameters
            {
                Credentials = new CoseCredentials(signingKey, CoseAlgorithms.Es256),
                Issuer = "https://issuer.example",
                Uri = "https://issuer.example/statuslists/1",
                StatusList = list,
                ExpiresAt = TimeProvider.System.GetUtcNow().AddHours(1),
            },
            cancellationToken
        );

        var statusListToken = await service.ReadAsync(
            token,
            uri: "https://issuer.example/statuslists/1",
            new CwtValidationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                ValidationKeys = [verificationKey],
                ValidIssuers = ["https://issuer.example"],
                TokenType = StatusListToken.CwtMediaType,
            },
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            cancellationToken
        );
        var status = statusListToken.StatusList.GetStatus(1);
        // end-snippet

        Assert.Equal(TokenStatuses.Suspended, status);
    }

    [Fact]
    public async Task SiteCwtTokenStatusCheckSample_Runs()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddCoseLibrary().AddCwtLibrary();
        await using var provider = services.BuildServiceProvider();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signingKey = keyFactory.CreateEcc(new KeyMetadata { KeyId = "ec-1" }, ecdsa);
        var verificationKey = keyFactory.CreateEccPublicKey(
            new KeyMetadata { KeyId = "ec-1" },
            ecdsa
        );
        var (listToken, token) = await IssueCwtTokensAsync(
            provider,
            signingKey,
            CancellationToken.None
        );
        var resolver = new MyStatusListResolver(
            new Dictionary<string, byte[]> { [ListUri] = listToken }
        );
        var validator = provider.GetRequiredService<ICwtValidator>();
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteCwtTokenStatusCheck
        var listParameters = new CwtValidationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidationKeys = [verificationKey],
            ValidIssuers = ["https://issuer.example"],
            TokenType = StatusListToken.CwtMediaType,
        };

        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidationKeys = [verificationKey],
            ValidIssuers = ["https://issuer.example"],
            TokenStatusCheck = new CwtTokenStatusCheck(resolver, listParameters),
        };

        var result = await validator.ValidateAsync(token, parameters, cancellationToken);
        var refusedAsSuspended =
            !result.IsValid
            && result.FailureCode == CwtValidationFailureCodes.TokenSuspended;
        // end-snippet

        Assert.True(refusedAsSuspended);
    }
}
