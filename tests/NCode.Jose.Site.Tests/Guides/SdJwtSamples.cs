// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.JsonWebKeys;
using NCode.Jose.Secrets;
using NCode.Jose.Secrets.KeyMaterial;
using NCode.Jose.Secrets.Keys;
using NCode.Jwk;
using NCode.Jwt;
using NCode.Jwt.SdJwt;
using NCode.Jwt.SdJwt.Issuance;
using NCode.Jwt.SdJwt.Presentation;
using NCode.Jwt.SdJwt.Verification;
using NCode.Jwt.Validation;

namespace NCode.Jose.Site.Guides;

public class SdJwtSamples
{
    private sealed class Parties : IAsyncDisposable
    {
        public Parties()
        {
            var services = new ServiceCollection();
            services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary().AddSdJwt();
            Provider = services.BuildServiceProvider();

            var keyFactory = Provider.GetRequiredService<ISecretKeyFactory>();
            IssuerKey = keyFactory.CreateEcc(
                new KeyMetadata { KeyId = "issuer" },
                IssuerEcdsa
            );
            HolderKey = keyFactory.CreateEcc(
                new KeyMetadata { KeyId = "holder" },
                HolderEcdsa
            );
            var algorithms = Provider
                .GetRequiredService<IAlgorithmCollectionProvider>()
                .Collection;
            if (!algorithms.TryGetSignatureAlgorithm("ES256", out var es256))
                Assert.Fail("ES256 is not registered.");
            IssuerCredentials = new JoseSigningCredentials(IssuerKey, es256);
            HolderCredentials = new JoseSigningCredentials(HolderKey, es256);

            var projections = Provider.GetRequiredService<IJsonWebKeyProjectionCatalog>();
            if (!projections.TryGet(HolderKey.KeyType, out var projection))
                Assert.Fail($"No JSON Web Key form for {HolderKey.KeyType}.");
            var exported = projection.ExportPublicKey(HolderKey);
            Assert.NotNull(exported);
            HolderJwk = exported;
        }

        private ECDsa IssuerEcdsa { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        private ECDsa HolderEcdsa { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        public ServiceProvider Provider { get; }

        public SecretKey IssuerKey { get; }

        public SecretKey HolderKey { get; }

        public JoseSigningCredentials IssuerCredentials { get; }

        public JoseSigningCredentials HolderCredentials { get; }

        public JsonWebKey HolderJwk { get; }

        public async ValueTask DisposeAsync()
        {
            await Provider.DisposeAsync();
            IssuerEcdsa.Dispose();
            HolderEcdsa.Dispose();
        }
    }

    private static ValueTask<SelectiveDisclosureJwt> IssueAsync(
        Parties parties,
        CancellationToken cancellationToken
    ) =>
        parties
            .Provider.GetRequiredService<ISdJwtIssuer>()
            .IssueAsync(
                new SdJwtIssuanceOptions
                {
                    SigningCredentials = parties.IssuerCredentials,
                    Claims = JsonElement.Parse(
                        """
                        {
                          "iss": "https://issuer.example",
                          "given_name": "Alice",
                          "family_name": "Smith",
                          "birthdate": "1990-04-01"
                        }
                        """
                    ),
                    DisclosablePaths = ["/given_name", "/family_name", "/birthdate"],
                    HolderKey = parties.HolderJwk,
                },
                cancellationToken
            );

    [Fact]
    public async Task SiteSdJwtServicesSample_Runs()
    {
        // Resolving each service is the assertion: GetRequiredService throws when one
        // isn't registered.
        // begin-snippet: SiteSdJwtServices
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary().AddSdJwt();
        await using var provider = services.BuildServiceProvider();

        var issuer = provider.GetRequiredService<ISdJwtIssuer>();
        var holder = provider.GetRequiredService<ISdJwtHolder>();
        var verifier = provider.GetRequiredService<ISdJwtVerifier>();
        // end-snippet
    }

    [Fact]
    public async Task SiteSdJwtIssueSample_Runs()
    {
        await using var parties = new Parties();
        var issuer = parties.Provider.GetRequiredService<ISdJwtIssuer>();
        var issuerCredentials = parties.IssuerCredentials;
        var holderJwk = parties.HolderJwk;
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteSdJwtIssue
        var sdJwt = await issuer.IssueAsync(
            new SdJwtIssuanceOptions
            {
                SigningCredentials = issuerCredentials,
                Claims = JsonElement.Parse(
                    """
                    {
                      "iss": "https://issuer.example",
                      "given_name": "Alice",
                      "family_name": "Smith",
                      "birthdate": "1990-04-01"
                    }
                    """
                ),
                DisclosablePaths = ["/given_name", "/family_name", "/birthdate"],
                HolderKey = holderJwk,
            },
            cancellationToken
        );
        var issued = sdJwt.ToString();
        // end-snippet

        var parts = issued.Split('~');

        Assert.Equal(3, sdJwt.Disclosures.Length);
        Assert.Equal(5, parts.Length);
    }

    [Fact]
    public async Task SiteSdJwtPresentSample_Runs()
    {
        await using var parties = new Parties();
        var holder = parties.Provider.GetRequiredService<ISdJwtHolder>();
        var holderCredentials = parties.HolderCredentials;
        var issued = (await IssueAsync(parties, CancellationToken.None)).ToString();
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteSdJwtPresent
        var sdJwt = holder.Parse(issued);
        var birthdate = holder
            .ResolveDisclosures(sdJwt)
            .Where(claim => claim.Path == "/birthdate")
            .Select(claim => claim.Disclosure);

        var presentation = await holder.CreatePresentationAsync(
            new SdJwtPresentationOptions
            {
                SdJwt = sdJwt,
                Disclosures = [.. birthdate],
                KeyBinding = new SdJwtKeyBindingOptions
                {
                    SigningCredentials = holderCredentials,
                    Audience = "https://verifier.example",
                    Nonce = "n-0S6_WzA2Mj",
                },
            },
            cancellationToken
        );
        // end-snippet

        var parsed = holder.Parse(presentation);

        Assert.True(parsed.HasKeyBinding);
        Assert.Single(parsed.Disclosures);
    }

    [Fact]
    public async Task SiteSdJwtVerifySample_Runs()
    {
        await using var parties = new Parties();
        var holder = parties.Provider.GetRequiredService<ISdJwtHolder>();
        var verifier = parties.Provider.GetRequiredService<ISdJwtVerifier>();
        var issuerKey = parties.IssuerKey;
        var sdJwt = await IssueAsync(parties, CancellationToken.None);
        var presentation = await holder.CreatePresentationAsync(
            new SdJwtPresentationOptions
            {
                SdJwt = sdJwt,
                Disclosures =
                [
                    .. sdJwt.Disclosures.Where(d => d.ClaimName == "birthdate"),
                ],
                KeyBinding = new SdJwtKeyBindingOptions
                {
                    SigningCredentials = parties.HolderCredentials,
                    Audience = "https://verifier.example",
                    Nonce = "n-0S6_WzA2Mj",
                },
            },
            CancellationToken.None
        );
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteSdJwtVerify
        var result = await verifier.VerifyAsync(
            presentation,
            new SdJwtVerificationParameters
            {
                IssuerJwtParameters = new JwtValidationParameters
                {
                    ValidSignatureAlgorithms = ["ES256"],
                }
                    .UseValidationKeys([issuerKey])
                    .ValidateIssuer("https://issuer.example"),
                KeyBinding = new SdJwtKeyBindingRequirement
                {
                    Audience = "https://verifier.example",
                    Nonce = "n-0S6_WzA2Mj",
                    ValidSignatureAlgorithms = ["ES256"],
                    MaxAge = TimeSpan.FromMinutes(5),
                },
            },
            cancellationToken
        );
        if (!result.IsValid)
            throw new UnauthorizedAccessException(
                $"Presentation refused: {result.FailureCode}"
            );

        var birthdate = result.Claims.GetProperty("birthdate").GetString();
        var hasName = result.Claims.TryGetProperty("given_name", out _);
        // end-snippet

        Assert.Equal("1990-04-01", birthdate);
        Assert.False(hasName);
    }
}
