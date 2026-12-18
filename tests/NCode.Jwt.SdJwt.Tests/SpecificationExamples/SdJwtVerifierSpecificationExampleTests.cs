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
/// specification gives. A Key Binding JWT is verified with the clock at the moment it was issued, and a presentation
/// fails once it leaves out a disclosure the <c>sd_hash</c> of its Key Binding JWT covers. The holder's private key
/// is not published and ES256 signatures are randomized, so no test signs a Key Binding JWT again.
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

        var result = await VerifyPresentationAsync(specificationExample, CancellationToken.None);

        Assert.True(result.IsValid, result.FailureReason);
        Assert.Empty(FindUnprocessedMembers(result.Claims));
        // Created from no disclosures, the canonical form only sorts each object's members by name, since the claims
        // hold no digest; it would leave out an unresolved placeholder, so the claims are checked for one first.
        var sortedMembers = DisclosureSalts.Create([]);
        Assert.Equal(
            sortedMembers.Canonicalize(specificationExample.ProcessedPayload),
            sortedMembers.Canonicalize(result.Claims)
        );
    }

    [Theory]
    [MemberData(nameof(GetPresentationExamples))]
    public async Task VerifyAsync_WhenThePresentationIsPublished_ReadsThePublishedPayload(
        string example
    )
    {
        var specificationExample = SpecificationExample.Load(example);

        var result = await VerifyPresentationAsync(specificationExample, CancellationToken.None);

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
    /// Binding JWT's payload is given, the requirement that a Key Binding JWT carry its audience and nonce, as
    /// <see cref="SdJwtTestHost.CreateKeyBindingRequirement"/> builds it.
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

        var audience = keyBindingPayload.GetProperty(JoseClaimNames.Payload.Aud).GetString() ?? "";
        var nonce = keyBindingPayload.GetProperty(JoseClaimNames.Payload.Nonce).GetString() ?? "";
        return new SdJwtVerificationParameters
        {
            IssuerJwtParameters = issuerJwtParameters,
            KeyBinding = SdJwtTestHost.CreateKeyBindingRequirement(audience, nonce),
        };
    }

    /// <summary>
    /// Verifies an example's published presentation, with its Key Binding JWT when it carries one, in a composition
    /// of its own.
    /// </summary>
    /// <param name="specificationExample">The example whose presentation is verified.</param>
    /// <param name="cancellationToken">A token to cancel the verification.</param>
    /// <returns>The result of the verification.</returns>
    private static async ValueTask<SdJwtVerificationResult> VerifyPresentationAsync(
        SpecificationExample specificationExample,
        CancellationToken cancellationToken
    )
    {
        await using var host = CreateHost(specificationExample);
        return await host.Verifier.VerifyAsync(
            specificationExample.Presentation ?? "",
            CreateParameters(host, specificationExample, specificationExample.KeyBinding),
            cancellationToken
        );
    }

    /// <summary>
    /// Finds each <c>_sd</c>, <c>_sd_alg</c> and <c>...</c> member anywhere in an element, the members a verifier
    /// removes once it has processed a payload, by the path of member names and array indexes that leads to it.
    /// </summary>
    private static List<string> FindUnprocessedMembers(JsonElement element, string path = "")
    {
        List<string> found = [];
        if (element.ValueKind == JsonValueKind.Array)
        {
            for (var index = 0; index < element.GetArrayLength(); index++)
                found.AddRange(FindUnprocessedMembers(element[index], $"{path}/{index}"));
        }
        else if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var member in element.EnumerateObject())
            {
                var memberPath = $"{path}/{member.Name}";
                if (
                    member.Name
                    is JoseClaimNames.Payload.Sd
                        or JoseClaimNames.Payload.SdAlg
                        or JoseClaimNames.Payload.SdArrayElement
                )
                    found.Add(memberPath);

                found.AddRange(FindUnprocessedMembers(member.Value, memberPath));
            }
        }

        return found;
    }

    #endregion
}
