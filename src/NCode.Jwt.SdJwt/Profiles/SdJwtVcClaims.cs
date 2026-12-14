// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Text.Json;
using NCode.Jose;

namespace NCode.Jwt.SdJwt.Profiles;

/// <summary>
/// The rules of the claims that type an SD-JWT VC, read from the issuer-signed payload: a profile that requires
/// <c>vct</c> is an SD-JWT VC profile, whose <c>aka_vcts</c> and <c>vct#integrity</c> claims the issuer and the
/// verifier check the same way.
/// </summary>
// See ADR-1653 decisions 2 and 3, and draft-ietf-oauth-sd-jwt-vc-28 §2.2.2.
internal static class SdJwtVcClaims
{
    /// <summary>
    /// The message of a refused <c>aka_vcts</c> claim, which the issuer and the verifier give alike.
    /// </summary>
    public const string InvalidAliasesMessage =
        "The 'aka_vcts' claim must be a non-empty array of non-empty strings without the 'vct' value.";

    /// <summary>
    /// The message of a refused <c>vct#integrity</c> claim, which the issuer and the verifier give alike.
    /// </summary>
    public const string InvalidIntegrityMessage =
        "The 'vct#integrity' claim must be a string of one or more hash expressions.";

    /// <summary>
    /// Determines whether a profile is an SD-JWT VC profile: one that requires the <c>vct</c> claim.
    /// </summary>
    /// <param name="profile">The profile, or <c>null</c> for a plain SD-JWT.</param>
    /// <returns><c>true</c> when the profile requires <c>vct</c>; otherwise, <c>false</c>.</returns>
    public static bool IsCredentialProfile(SdJwtProfile? profile) =>
        profile is not null && profile.RequiredClaims.Contains(JoseClaimNames.Payload.Vct);

    /// <summary>
    /// Reads the <c>aka_vcts</c> claim of an issuer-signed payload.
    /// </summary>
    /// <param name="payload">The issuer-signed payload.</param>
    /// <param name="credentialType">The credential's <c>vct</c>, which no alias may equal.</param>
    /// <param name="aliases">The aliases in order; none when the claim is absent or refused.</param>
    /// <returns><c>true</c> when the claim is absent, or is a non-empty array of non-empty strings none of which is
    /// <paramref name="credentialType"/>, compared ordinally; otherwise, <c>false</c>.</returns>
    public static bool TryReadAliases(
        JsonElement payload,
        string credentialType,
        out ImmutableArray<string> aliases
    )
    {
        aliases = [];
        if (!payload.TryGetProperty(JoseClaimNames.Payload.AkaVcts, out var claim))
            return true;

        if (claim.ValueKind != JsonValueKind.Array)
            return false;

        var length = claim.GetArrayLength();
        if (length == 0)
            return false;

        var builder = ImmutableArray.CreateBuilder<string>(length);
        foreach (var item in claim.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
                return false;

            var alias = item.GetString();
            if (
                string.IsNullOrEmpty(alias)
                || string.Equals(alias, credentialType, StringComparison.Ordinal)
            )
                return false;

            builder.Add(alias);
        }

        aliases = builder.MoveToImmutable();
        return true;
    }

    /// <summary>
    /// Reads the <c>vct#integrity</c> claim of an issuer-signed payload.
    /// </summary>
    /// <param name="payload">The issuer-signed payload.</param>
    /// <param name="integrity">The claim's value; <c>null</c> when it is absent or refused.</param>
    /// <returns><c>true</c> when the claim is absent, or is a string of one or more well-formed hash expressions;
    /// otherwise, <c>false</c>.</returns>
    public static bool TryReadIntegrity(JsonElement payload, out string? integrity)
    {
        integrity = null;
        if (!payload.TryGetProperty(JoseClaimNames.Payload.VctIntegrity, out var claim))
            return true;

        if (claim.ValueKind != JsonValueKind.String)
            return false;

        var value = claim.GetString();
        if (value is null || !VctIntegrity.IsWellFormed(value))
            return false;

        integrity = value;
        return true;
    }
}
