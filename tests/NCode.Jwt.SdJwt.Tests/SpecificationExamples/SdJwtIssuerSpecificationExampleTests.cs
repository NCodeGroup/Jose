// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NCode.Jose;
using NCode.Jwk;
using NCode.Jwt.SdJwt.Issuance;

namespace NCode.Jwt.SdJwt.Tests.SpecificationExamples;

/// <summary>
/// Proves the SD-JWT issuer against the examples RFC 9901 publishes: given an example's claims, the claims its text
/// makes selectively disclosable and its published salts, which the issuer draws through its random source, the issuer
/// issues the published disclosures and the published payload. The package encodes each disclosure in compact JSON,
/// where the specification's encoder writes a space after each separator, so the issued digests differ from the
/// published ones; <see cref="DisclosureSalts"/> compares each digest by the salt of the disclosure it names. A decoy
/// digest hashes a random value no test can fix, so the issuer adds none and the comparison leaves the published ones
/// out. ES256 signatures are randomized, so the issuer signs with a key of its own.
/// </summary>
public sealed class SdJwtIssuerSpecificationExampleTests : BaseTests
{
    /// <summary>
    /// Gets each example that publishes an issuance, by its data file.
    /// </summary>
    public static TheoryData<string> GetIssuanceExamples() =>
        [
            .. SpecificationExample
                .ListFileNames()
                .Where(fileName => SpecificationExample.Load(fileName).Claims is not null),
        ];

    /// <summary>
    /// Gets or sets the composition the test issued with, once a test has issued.
    /// </summary>
    private SdJwtTestHost? Host { get; set; }

    /// <summary>
    /// Disposes the composition the test issued with.
    /// </summary>
    protected override async ValueTask DisposeAsyncCore()
    {
        if (Host is not null)
            await Host.DisposeAsync();
    }

    #region IssueAsync Tests

    [Theory]
    [MemberData(nameof(GetIssuanceExamples))]
    public async Task IssueAsync_WithThePublishedSalts_IssuesThePublishedDisclosures(string example)
    {
        var specificationExample = SpecificationExample.Load(example);
        var published = ParsePublishedDisclosures(specificationExample);

        var (sdJwt, _) = await IssueAsync(specificationExample, CancellationToken.None);

        var publishedSalts = DisclosureSalts.Create(published);
        var issuedSalts = DisclosureSalts.Create(sdJwt.Disclosures);
        Assert.Equal(
            published.Select(disclosure =>
                (
                    disclosure.Salt,
                    disclosure.ClaimName,
                    publishedSalts.Canonicalize(disclosure.Value)
                )
            ),
            sdJwt.Disclosures.Select(disclosure =>
                (disclosure.Salt, disclosure.ClaimName, issuedSalts.Canonicalize(disclosure.Value))
            )
        );
    }

    [Theory]
    [MemberData(nameof(GetIssuanceExamples))]
    public async Task IssueAsync_WithThePublishedSalts_IssuesThePublishedPayload(string example)
    {
        var specificationExample = SpecificationExample.Load(example);
        var published = ParsePublishedDisclosures(specificationExample);

        var (sdJwt, payload) = await IssueAsync(specificationExample, CancellationToken.None);

        Assert.Equal(
            DisclosureSalts.Create(published).Canonicalize(specificationExample.Payload),
            DisclosureSalts.Create(sdJwt.Disclosures).Canonicalize(payload)
        );
    }

    #endregion

    #region Scaffolding

    /// <summary>
    /// Parses each disclosure an example publishes in its encoded form.
    /// </summary>
    private static IReadOnlyList<Disclosure> ParsePublishedDisclosures(
        SpecificationExample specificationExample
    ) =>
        [
            .. specificationExample.Disclosures.Select(disclosure =>
                Disclosure.Parse(disclosure.Encoded ?? "")
            ),
        ];

    /// <summary>
    /// Issues an example's claims with its published salts, from a random source that hands them out in the order the
    /// specification lists the disclosures and that each test verifies hands out every one, and decodes the issued
    /// payload.
    /// </summary>
    private async ValueTask<(SelectiveDisclosureJwt SdJwt, JsonElement Payload)> IssueAsync(
        SpecificationExample specificationExample,
        CancellationToken cancellationToken
    )
    {
        string[] salts =
        [
            .. specificationExample.Disclosures.Select(disclosure => disclosure.Salt),
        ];
        var drawn = 0;
        var randomSource = CreateStrictMock<ISdJwtRandomSource>();
        randomSource
            .Setup(x => x.NextSalt())
            .Returns(() => salts[drawn++])
            .Verifiable(Times.Exactly(salts.Length));
        var host = new SdJwtTestHost(configureServices: services =>
            services.Replace(ServiceDescriptor.Singleton(randomSource.Object))
        );
        Host = host;

        var sdJwt = await host.Issuer.IssueAsync(
            CreateIssuanceParameters(host, specificationExample),
            cancellationToken
        );
        var payload = await host.DecodePayloadAsync(
            sdJwt.IssuerSignedJwt,
            host.IssuerKey,
            cancellationToken
        );
        return (sdJwt, payload);
    }

    /// <summary>
    /// Creates the parameters that issue an example: its claims with the <c>iss</c>, <c>iat</c> and <c>exp</c> claims
    /// of its published payload, the claims its text makes selectively disclosable, and the holder key of its published
    /// <c>cnf</c> claim, when it has one.
    /// </summary>
    private static SdJwtIssuanceParameters CreateIssuanceParameters(
        SdJwtTestHost host,
        SpecificationExample specificationExample
    )
    {
        var payload = specificationExample.Payload;
        var claims = JsonSerializer.SerializeToNode(specificationExample.Claims)?.AsObject() ?? [];
        foreach (
            var name in (string[])
                [JoseClaimNames.Payload.Iss, JoseClaimNames.Payload.Iat, JoseClaimNames.Payload.Exp]
        )
        {
            if (payload.TryGetProperty(name, out var value))
                claims[name] = JsonSerializer.SerializeToNode(value);
        }

        var holderKey = payload.TryGetProperty(JoseClaimNames.Payload.Cnf, out var cnf)
            ? new JsonWebKey(cnf.GetProperty(JoseClaimNames.Header.Jwk))
            : null;
        return new SdJwtIssuanceParameters
        {
            SigningCredentials = host.IssuerCredentials,
            Claims = JsonSerializer.SerializeToElement(claims),
            DisclosablePaths = specificationExample.DisclosablePaths,
            HolderKey = holderKey,
        };
    }

    #endregion
}
