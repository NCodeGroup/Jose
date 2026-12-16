// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt;
using NCode.Jwt.Issuance;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Site.Guides;

// begin-snippet: SiteJwtTenantRequirement
public sealed record TenantRequirement(string Tenant) : IJwtValidationRequirement;

public sealed class TenantHandler : JwtValidationHandler<TenantRequirement>
{
    protected override ValueTask HandleRequirementAsync(
        JwtValidationContext context,
        TenantRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        var payload = context.DecodedJwt.Payload;
        if (
            payload.TryGetProperty("tid", out var tenant)
            && tenant.ValueKind == JsonValueKind.String
            && tenant.ValueEquals(requirement.Tenant)
        )
            context.Succeed(requirement);
        else
            context.Fail(
                JwtValidationFailureCodes.InvalidClaim,
                "The tenant doesn't match."
            );

        return ValueTask.CompletedTask;
    }
}

// end-snippet

public class IssueAndValidateAJwtSamples
{
    /// <summary>
    /// Gets the fixed time the certificate chain sample's clock starts at, so the certificates' validity doesn't
    /// depend on the day the test runs.
    /// </summary>
    private static DateTimeOffset StartTime { get; } =
        new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static ServiceProvider CreateProvider(bool withTenantHandler = false)
    {
        var services = new ServiceCollection();
        var jwt = services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        if (withTenantHandler)
            jwt.AddJwtValidationHandler<TenantHandler>();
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

    private static ValueTask<string> IssueAsync(
        ServiceProvider provider,
        JoseSigningCredentials credentials,
        string issuer,
        IReadOnlyCollection<Claim> claims,
        CancellationToken cancellationToken
    )
    {
        var now = TimeProvider.System.GetUtcNow();
        return provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(
                new JwtIssuanceParameters
                {
                    SigningCredentials = credentials,
                    Issuer = issuer,
                    Audiences = ["https://api.example"],
                    IssuedAt = now,
                    NotBefore = now,
                    Expires = now.AddMinutes(5),
                    SubjectClaims = claims,
                },
                cancellationToken
            );
    }

    private static JwtValidationParameters CreatePolicy(SecretKey key) =>
        new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
            .UseValidationKeys([key])
            .ValidateIssuer("https://issuer.example")
            .ValidateAudience("https://api.example")
            .ValidateTokenType(JoseTokenTypes.Jwt)
            .ValidateTokenLifetime();

    /// <summary>
    /// Creates a root and an issuer certificate it issues, both valid around the given time, the issuer certificate
    /// naming <c>https://issuer.example/tokens</c> as its URI Subject Alternative Name.
    /// </summary>
    /// <param name="now">The time the certificates are valid around.</param>
    /// <returns>The root without its private key, and the issuer certificate with its private key.</returns>
    private static (X509Certificate2 Root, X509Certificate2 Leaf) CreateCertificates(
        DateTimeOffset now
    )
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest(
            "CN=Root",
            rootKey,
            HashAlgorithmName.SHA256
        );
        rootRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(true, false, 0, true)
        );
        using var rootWithKey = rootRequest.CreateSelfSigned(
            now.AddDays(-1),
            now.AddDays(1)
        );

        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest(
            "CN=Example Issuer",
            leafKey,
            HashAlgorithmName.SHA256
        );
        var names = new SubjectAlternativeNameBuilder();
        names.AddUri(new Uri("https://issuer.example/tokens"));
        leafRequest.CertificateExtensions.Add(names.Build());
        using var issued = leafRequest.Create(
            rootWithKey,
            now.AddHours(-1),
            now.AddHours(1),
            [1, 2]
        );
        var leaf = issued.CopyWithPrivateKey(leafKey);
        var root = X509CertificateLoader.LoadCertificate(rootWithKey.RawData);
        return (root, leaf);
    }

    [Fact]
    public async Task SiteJwtServicesSample_Runs()
    {
        // Resolving each service is the assertion: GetRequiredService throws when one
        // isn't registered.
        // begin-snippet: SiteJwtServices
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        await using var provider = services.BuildServiceProvider();

        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var validator = provider.GetRequiredService<IJwtValidator>();
        // end-snippet
    }

    [Fact]
    public async Task SiteJwtIssueSample_Runs()
    {
        await using var provider = CreateProvider();
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var (_, credentials) = CreateSigning(provider);
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteJwtIssue
        var now = TimeProvider.System.GetUtcNow();
        var token = await jwtIssuer.IssueAsync(
            new JwtIssuanceParameters
            {
                SigningCredentials = credentials,
                Issuer = "https://issuer.example",
                Audiences = ["https://api.example"],
                IssuedAt = now,
                NotBefore = now,
                Expires = now.AddMinutes(5),
                SubjectClaims =
                [
                    new Claim("sub", "alice"),
                    new Claim("scope", "orders.read"),
                ],
            },
            cancellationToken
        );
        // end-snippet

        var parts = token.Split('.');

        Assert.Equal(3, parts.Length);
    }

    [Fact]
    public async Task SiteJwtValidateSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(
            provider,
            credentials,
            "https://issuer.example",
            [new Claim("sub", "alice")],
            CancellationToken.None
        );
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteJwtValidate
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([key])
            .ValidateIssuer("https://issuer.example")
            .ValidateAudience("https://api.example")
            .ValidateTokenType(JoseTokenTypes.Jwt)
            .ValidateTokenLifetime();

        var result = await validator.ValidateAsync(token, parameters, cancellationToken);
        if (!result.IsValid)
            throw new UnauthorizedAccessException($"Token refused: {result.FailureCode}");

        var identity = await result.GetClaimsIdentityAsync(cancellationToken);
        var subject = identity.FindFirst("sub")?.Value;
        // end-snippet

        Assert.Equal("alice", subject);
    }

    [Fact]
    public async Task SiteJwtCertificateChainSample_Runs()
    {
        // A fixed clock, so the certificates' validity doesn't depend on the day the test runs.
        var timeProvider = new FakeTimeProvider(StartTime);
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(timeProvider);
        services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        await using var provider = services.BuildServiceProvider();
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var resolver = provider.GetRequiredService<IX509ChainKeyResolver>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var algorithms = provider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        if (!algorithms.TryGetSignatureAlgorithm("ES256", out var es256))
            Assert.Fail("ES256 is not registered.");
        var (root, leaf) = CreateCertificates(StartTime);
        using var trustAnchor = root;
        using var issuerCertificate = leaf;
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteJwtCertificateChain
        var signingKey = keyFactory.Create(
            new KeyMetadata(),
            new X509Certificate2Collection { issuerCertificate, trustAnchor }
        );
        var now = timeProvider.GetUtcNow();
        var token = await jwtIssuer.IssueAsync(
            new JwtIssuanceParameters
            {
                SigningCredentials = new JoseSigningCredentials(signingKey, es256),
                IncludeCertificateChain = true,
                Issuer = "https://issuer.example/tokens",
                IssuedAt = now,
                NotBefore = now,
                Expires = now.AddMinutes(5),
                SubjectClaims = [new Claim("sub", "alice")],
            },
            cancellationToken
        );

        var result = await validator.ValidateAsync(
            token,
            new JwtValidationParameters { ValidSignatureAlgorithms = ["ES256"] }
                .UseX509CertificateChain(resolver, [trustAnchor])
                .ValidateTokenLifetime(),
            cancellationToken
        );
        // end-snippet

        Assert.True(result.IsValid, result.FailureCode);
    }

    [Fact]
    public async Task SiteJwtReplaySample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (key, credentials) = CreateSigning(provider);
        Claim[] claims = [new Claim("sub", "alice"), new Claim("jti", "b7f3c2e1")];
        const string issuer = "https://issuer.example";
        var token = await IssueAsync(
            provider,
            credentials,
            issuer,
            claims,
            CancellationToken.None
        );
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteJwtReplay
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([key])
            .ValidateIssuer("https://issuer.example")
            .ValidateAudience("https://api.example")
            .ValidateTokenLifetime()
            .ValidateTokenReplay();

        var first = await validator.ValidateAsync(token, parameters, cancellationToken);
        var second = await validator.ValidateAsync(token, parameters, cancellationToken);
        var refusedAsReplayed =
            first.IsValid
            && second.FailureCode == JwtValidationFailureCodes.TokenReplayed;
        // end-snippet

        Assert.True(refusedAsReplayed);
    }

    [Fact]
    public async Task SiteJwtFailureCodeSample_Runs()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(
            provider,
            credentials,
            "https://attacker.example",
            [new Claim("sub", "alice")],
            CancellationToken.None
        );
        var parameters = CreatePolicy(key);
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteJwtFailureCode
        var result = await validator.ValidateAsync(token, parameters, cancellationToken);
        var refusedForIssuer =
            !result.IsValid
            && result.FailureCode == JwtValidationFailureCodes.InvalidIssuer;
        // end-snippet

        Assert.True(refusedForIssuer);
    }

    [Fact]
    public async Task SiteJwtTenantRequirementSample_Runs()
    {
        await using var provider = CreateProvider(withTenantHandler: true);
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(
            provider,
            credentials,
            "https://issuer.example",
            [new Claim("sub", "alice"), new Claim("tid", "contoso")],
            CancellationToken.None
        );
        var policy = CreatePolicy(key).AddRequirement(new TenantRequirement("contoso"));

        var result = await validator.ValidateAsync(token, policy, CancellationToken.None);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheTenantDiffers_FailsWithInvalidClaim()
    {
        await using var provider = CreateProvider(withTenantHandler: true);
        var validator = provider.GetRequiredService<IJwtValidator>();
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(
            provider,
            credentials,
            "https://issuer.example",
            [new Claim("sub", "alice"), new Claim("tid", "fabrikam")],
            CancellationToken.None
        );
        var policy = CreatePolicy(key).AddRequirement(new TenantRequirement("contoso"));

        var result = await validator.ValidateAsync(token, policy, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(JwtValidationFailureCodes.InvalidClaim, result.FailureCode);
    }

    [Fact]
    public async Task SiteJwtRegisterHandlerSample_Runs()
    {
        // begin-snippet: SiteJwtRegisterHandler
        var services = new ServiceCollection();
        services
            .AddSecretsLibrary()
            .AddJoseLibrary()
            .AddJwtLibrary()
            .AddJwtValidationHandler<TenantHandler>();
        // end-snippet
        await using var provider = services.BuildServiceProvider();
        var (key, credentials) = CreateSigning(provider);
        var token = await IssueAsync(
            provider,
            credentials,
            "https://issuer.example",
            [new Claim("sub", "alice"), new Claim("tid", "contoso")],
            CancellationToken.None
        );

        // begin-snippet: SiteJwtAddRequirement
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([key])
            .ValidateIssuer("https://issuer.example")
            .ValidateAudience("https://api.example")
            .ValidateTokenLifetime()
            .AddRequirement(new TenantRequirement("contoso"));
        // end-snippet

        var result = await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, parameters, CancellationToken.None);
        Assert.True(result.IsValid);
    }
}
