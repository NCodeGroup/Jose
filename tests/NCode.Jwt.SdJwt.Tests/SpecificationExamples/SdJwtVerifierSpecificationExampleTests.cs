// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jose;
using NCode.Jwt.SdJwt.Verification;

namespace NCode.Jwt.SdJwt.Tests.SpecificationExamples;

/// <summary>
/// Proves the SD-JWT verifier against the examples RFC 9901 publishes: each published SD-JWT verifies with the issuer
/// key of Appendix A.5 and resolves every published disclosure, and each published presentation verifies, with its Key
/// Binding JWT when it carries one, to the published payload of its issuer-signed JWT and the processed payload the
/// specification gives. A Key Binding JWT is verified
/// with the clock at the moment it was issued, and fails once the presentation leaves out a disclosure its
/// <c>sd_hash</c> covers. The holder's private key is not published and ES256 signatures are randomized, so no test
/// signs a Key Binding JWT again.
/// </summary>
public sealed class SdJwtVerifierSpecificationExampleTests
{
    /// <summary>
    /// Gets each example that publishes an issued SD-JWT, by its data file.
    /// </summary>
    public static TheoryData<string> GetSdJwtExamples() =>
        GetExamples(specificationExample => specificationExample.SdJwt is not null);

    /// <summary>
    /// Gets each example that publishes a presentation, by its data file.
    /// </summary>
    public static TheoryData<string> GetPresentationExamples() =>
        GetExamples(specificationExample => specificationExample.Presentation is not null);

    /// <summary>
    /// Gets each example that publishes a presentation with a Key Binding JWT, by its data file.
    /// </summary>
    public static TheoryData<string> GetKeyBindingExamples() =>
        GetExamples(specificationExample => specificationExample.KeyBinding is not null);

    /// <summary>
    /// Gets each example that <paramref name="predicate"/> selects, by its data file, reading each data file once.
    /// </summary>
    private static TheoryData<string> GetExamples(Func<SpecificationExample, bool> predicate) =>
        [
            .. SpecificationExample
                .ListFileNames()
                .Where(fileName => predicate(SpecificationExample.Load(fileName))),
        ];

    #region VerifyAsync Tests

    [Theory]
    [MemberData(nameof(GetSdJwtExamples))]
    public async Task VerifyAsync_WhenTheSdJwtIsPublished_ResolvesEveryPublishedDisclosure(
        string example
    )
    {
        var specificationExample = SpecificationExample.Load(example);
        await using var host = CreateHost(specificationExample);

        var result = await host.Verifier.VerifyAsync(
            specificationExample.SdJwt ?? "",
            CreateParameters(host, specificationExample, keyBinding: null),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
        Assert.Equal(
            specificationExample
                .Disclosures.Select(disclosure => disclosure.Encoded)
                .Order(StringComparer.Ordinal),
            result
                .Disclosures.Select(disclosed => disclosed.Disclosure.Encoded)
                .Order(StringComparer.Ordinal)
        );
    }

    [Theory]
    [MemberData(nameof(GetPresentationExamples))]
    public async Task VerifyAsync_WhenThePresentationIsPublished_DisclosesTheProcessedPayload(
        string example
    )
    {
        var specificationExample = SpecificationExample.Load(example);
        await using var host = CreateHost(specificationExample);

        var result = await host.Verifier.VerifyAsync(
            specificationExample.Presentation ?? "",
            CreateParameters(host, specificationExample, specificationExample.KeyBinding),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
        var canonical = DisclosureSalts.Create([]);
        Assert.Equal(
            canonical.Canonicalize(specificationExample.ProcessedPayload),
            canonical.Canonicalize(result.Claims)
        );
    }

    [Theory]
    [MemberData(nameof(GetPresentationExamples))]
    public async Task VerifyAsync_WhenThePresentationIsPublished_ReadsThePublishedPayload(
        string example
    )
    {
        var specificationExample = SpecificationExample.Load(example);
        await using var host = CreateHost(specificationExample);

        var result = await host.Verifier.VerifyAsync(
            specificationExample.Presentation ?? "",
            CreateParameters(host, specificationExample, specificationExample.KeyBinding),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.FailureReason);
        Assert.True(JsonElement.DeepEquals(specificationExample.Payload, result.IssuerJwt.Payload));
    }

    [Theory]
    [MemberData(nameof(GetKeyBindingExamples))]
    public async Task VerifyAsync_WhenAPresentedDisclosureIsLeftOut_FailsWithInvalidSdHash(
        string example
    )
    {
        var specificationExample = SpecificationExample.Load(example);
        await using var host = CreateHost(specificationExample);
        var parts = (specificationExample.Presentation ?? "").Split(
            SelectiveDisclosureJwt.Separator
        );
        var presentation = string.Join(
            SelectiveDisclosureJwt.Separator,
            parts.Where((_, index) => index != 1)
        );

        var result = await host.Verifier.VerifyAsync(
            presentation,
            CreateParameters(host, specificationExample, specificationExample.KeyBinding),
            CancellationToken.None
        );

        Assert.Equal(SdJwtVerificationFailureCodes.InvalidSdHash, result.FailureCode);
    }

    #endregion

    #region Scaffolding

    /// <summary>
    /// Creates the composition that verifies an example, with its clock at the moment the example's Key Binding JWT
    /// was issued, when it has one.
    /// </summary>
    private static SdJwtTestHost CreateHost(SpecificationExample specificationExample)
    {
        if (specificationExample.KeyBinding is not { } keyBinding)
            return new SdJwtTestHost();

        var issuedAt = keyBinding.GetProperty(JoseClaimNames.Payload.Iat).GetInt64();
        return new SdJwtTestHost(startTime: DateTimeOffset.FromUnixTimeSeconds(issuedAt));
    }

    /// <summary>
    /// Creates the policy that verifies an example: the issuer key of its data file and <c>ES256</c>, and when a Key
    /// Binding JWT's payload is given, a Key Binding JWT with its audience and nonce, signed with <c>ES256</c> at most
    /// five minutes before the clock.
    /// </summary>
    private static SdJwtVerificationParameters CreateParameters(
        SdJwtTestHost host,
        SpecificationExample specificationExample,
        JsonElement? keyBinding
    )
    {
        var issuerKey = SpecificationExample.CreatePublicKey(
            host.ServiceProvider,
            specificationExample.Keys[0]
        );
        var issuerJwtParameters = host.CreateIssuerJwtParameters(issuerKey);
        if (keyBinding is not { } keyBindingPayload)
            return new SdJwtVerificationParameters { IssuerJwtParameters = issuerJwtParameters };

        return new SdJwtVerificationParameters
        {
            IssuerJwtParameters = issuerJwtParameters,
            KeyBinding = new SdJwtKeyBindingRequirement
            {
                Audience = keyBindingPayload.GetProperty(JoseClaimNames.Payload.Aud).GetString()
                    ?? "",
                Nonce = keyBindingPayload.GetProperty(JoseClaimNames.Payload.Nonce).GetString()
                    ?? "",
                ValidSignatureAlgorithms = [SdJwtTestHost.Es256],
                MaxAge = TimeSpan.FromMinutes(5),
            },
        };
    }

    #endregion
}
