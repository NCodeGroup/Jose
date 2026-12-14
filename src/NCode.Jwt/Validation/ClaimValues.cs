// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jose.Json;

namespace NCode.Jwt.Validation;

/// <summary>
/// Holds the rule for a claim value that counts as absent: <c>null</c>, undefined or an empty string.
/// </summary>
// RequiredClaimRequirementHandler and AnyRequiredClaimRequirementHandler both judge a claim's value here, so the two
// requirements agree about the same token. See ADR-1643 decision 5 and ADR-1644.
internal static class ClaimValues
{
    /// <summary>
    /// Determines whether a claim's value is <c>null</c>, undefined or an empty string.
    /// </summary>
    /// <param name="claim">The claim's value.</param>
    /// <returns><see langword="true"/> when the claim is null or empty; otherwise, <see langword="false"/>.</returns>
    public static bool IsNullOrEmpty(JsonElement claim) =>
        claim.IsNullOrUndefined()
        || (claim.ValueKind == JsonValueKind.String && claim.ValueEquals(string.Empty));
}
