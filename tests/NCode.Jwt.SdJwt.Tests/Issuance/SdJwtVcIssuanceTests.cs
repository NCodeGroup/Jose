// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jwt.SdJwt.Issuance;
using NCode.Jwt.SdJwt.Profiles;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.SdJwt.Tests.Issuance;

// See ADR-1652 decision 3 and ADR-1653 decisions 2 and 3.
public sealed class SdJwtVcIssuanceTests : BaseTests
{
    private const string CredentialType = "https://credentials.example/identity";

    /// <summary>
    /// Writes the claims of an SD-JWT VC: its six non-disclosable claims, and <c>given_name</c>.
    /// </summary>
    /// <param name="extraMembers">JSON members, each followed by a comma, that join the claims.</param>
    /// <returns>The JSON claims.</returns>
    private static string CreateClaimsJson(string extraMembers) => $$"""
        {
          {{extraMembers}}
          "iss": "https://issuer.example",
          "iat": 1781524800,
          "vct": "{{CredentialType}}",
          "status": { "status_list": { "idx": 7, "uri": "https://issuer.example/statuslists/1" } },
          "given_name": "John"
        }
        """;

    /// <summary>
    /// Writes the claims of an SD-JWT VC with every credential claim.
    /// </summary>
    /// <returns>The JSON claims.</returns>
    private static string CreateFullClaimsJson() =>
        CreateClaimsJson(
            """
            "aka_vcts": ["urn:example:identity"],
            "vct#integrity": "sha256-AAAA",
            """
        );

    /// <summary>
    /// Reads the JOSE header of a compact JWS.
    /// </summary>
    /// <param name="jwt">The compact JWS.</param>
    /// <returns>The header.</returns>
    private static JsonElement ReadHeader(string jwt)
    {
        var segment = jwt[..jwt.IndexOf('.', StringComparison.Ordinal)];
        var bytes = BinaryTextEncoding.DecodeToArray(segment, BinaryTextFormat.Base64UrlStrict);
        return JsonElement.Parse(SecureEncoding.UTF8.GetString(bytes));
    }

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
    /// Issues an SD-JWT VC with <c>given_name</c> disclosable and the holder's key bound.
    /// </summary>
    /// <param name="claimsJson">The JSON claims.</param>
    /// <param name="signingKey">The key that signs, or <c>null</c> for the issuer's key.</param>
    /// <param name="includeCertificateChain"><c>true</c> to write <c>x5c</c>.</param>
    /// <param name="cancellationToken">A token to cancel the issuance.</param>
    /// <returns>The issued SD-JWT.</returns>
    private ValueTask<SelectiveDisclosureJwt> IssueAsync(
        string claimsJson,
        SecretKey? signingKey,
        bool includeCertificateChain,
        CancellationToken cancellationToken
    ) =>
        Host.Issuer.IssueAsync(
            new SdJwtIssuanceParameters
            {
                SigningCredentials = signingKey is null
                    ? Host.IssuerCredentials
                    : Host.CreateCredentials(signingKey),
                Claims = JsonElement.Parse(claimsJson),
                DisclosablePaths = ["/given_name"],
                HolderKey = Host.HolderJwk,
                Profile = SdJwtProfiles.SdJwtVc,
                IncludeCertificateChain = includeCertificateChain,
            },
            cancellationToken
        );

    #region IssueAsync Tests

    [Theory]
    [InlineData("iss")]
    [InlineData("iat")]
    [InlineData("vct")]
    [InlineData("aka_vcts")]
    [InlineData("vct#integrity")]
    [InlineData("status")]
    public async Task IssueAsync_CredentialClaim_PassesThroughToThePayload(string claimName)
    {
        var claimsJson = CreateFullClaimsJson();
        var issued = await IssueAsync(claimsJson, null, false, CancellationToken.None);

        var payload = await Host.DecodePayloadAsync(
            issued.IssuerSignedJwt,
            Host.IssuerKey,
            CancellationToken.None
        );

        var input = JsonElement.Parse(claimsJson);
        Assert.True(
            JsonElement.DeepEquals(payload.GetProperty(claimName), input.GetProperty(claimName))
        );
    }

    [Fact]
    public async Task IssueAsync_CredentialWithAHolderKey_BindsTheKey()
    {
        var issued = await IssueAsync(CreateFullClaimsJson(), null, false, CancellationToken.None);

        var payload = await Host.DecodePayloadAsync(
            issued.IssuerSignedJwt,
            Host.IssuerKey,
            CancellationToken.None
        );

        Assert.Equal(JsonValueKind.Object, payload.GetProperty("cnf").GetProperty("jwk").ValueKind);
    }

    [Fact]
    public async Task IssueAsync_CredentialWithADisclosableClaim_WithholdsTheClaim()
    {
        var issued = await IssueAsync(CreateFullClaimsJson(), null, false, CancellationToken.None);

        var payload = await Host.DecodePayloadAsync(
            issued.IssuerSignedJwt,
            Host.IssuerKey,
            CancellationToken.None
        );

        Assert.False(payload.TryGetProperty("given_name", out _));
    }

    [Fact]
    public async Task IssueAsync_CredentialWithoutTheChain_TypesTheHeaderWithoutX5c()
    {
        var issued = await IssueAsync(CreateFullClaimsJson(), null, false, CancellationToken.None);

        var header = ReadHeader(issued.IssuerSignedJwt);

        Assert.Equal("dc+sd-jwt", header.GetProperty("typ").GetString());
        Assert.False(header.TryGetProperty("x5c", out _));
    }

    [Theory]
    [InlineData("\"aka_vcts\": [],", "aka_vcts")]
    [InlineData("\"aka_vcts\": [\"https://credentials.example/identity\"],", "aka_vcts")]
    [InlineData("\"vct#integrity\": \"sha256\",", "vct#integrity")]
    public async Task IssueAsync_MalformedTypeClaim_ThrowsNamingTheClaim(
        string extraMembers,
        string claimName
    )
    {
        var claimsJson = CreateClaimsJson(extraMembers);

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await IssueAsync(claimsJson, null, false, CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.Contains(claimName, exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task IssueAsync_CertificateChain_WritesX5cLeafIntermediateRoot()
    {
        var factory = Host.ServiceProvider.GetRequiredService<ISecretKeyFactory>();
        var signingKey = Certificates.CreateSigningKey(factory, Certificates.Leaf);

        var issued = await IssueAsync(
            CreateFullClaimsJson(),
            signingKey,
            true,
            CancellationToken.None
        );

        var header = ReadHeader(issued.IssuerSignedJwt);
        var chain = header
            .GetProperty("x5c")
            .EnumerateArray()
            .Select(element => element.GetString())
            .ToArray();
        X509Certificate2[] expected =
        [
            Certificates.Leaf,
            Certificates.Intermediate,
            Certificates.Root,
        ];
        Assert.Equal(
            expected.Select(certificate =>
                BinaryTextEncoding.EncodeToString(certificate.RawData, BinaryTextFormat.Base64)
            ),
            chain
        );
    }

    [Fact]
    public async Task IssueAsync_CertificateChainWithAKeyWithoutACertificate_Throws()
    {
        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await IssueAsync(CreateFullClaimsJson(), null, true, CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    #endregion
}
