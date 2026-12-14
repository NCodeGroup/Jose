// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Holds the rule for the <c>format</c> member of a subject identifier (<c>RFC 9493</c> §3), which must be present and a
/// non-empty string, for the members a builder writes and for the JSON a reader reads.
/// </summary>
// SecurityEventTokenBuilder and SecurityEventTokenClaimExtensions both check a sub_id here, so the builder writes only
// a sub_id that the reader accepts. See ADR-1643 decisions 6 and 7.
internal static class SubjectIdentifierFormat
{
    /// <summary>
    /// The name of the member that a subject identifier holds its format in.
    /// </summary>
    public const string MemberName = "format";

    /// <summary>
    /// Determines whether the members of a subject identifier hold a non-empty string format.
    /// </summary>
    /// <param name="subjectIdentifier">The members of the subject identifier that a builder writes.</param>
    /// <returns><see langword="true"/> when the identifier names its format; otherwise, <see langword="false"/>.</returns>
    public static bool IsPresent(IReadOnlyDictionary<string, object> subjectIdentifier) =>
        subjectIdentifier.TryGetValue(MemberName, out var format)
        && format is string { Length: > 0 };

    /// <summary>
    /// Determines whether a subject identifier is a JSON object that holds a non-empty string format.
    /// </summary>
    /// <param name="subjectIdentifier">The subject identifier that a token carries.</param>
    /// <returns><see langword="true"/> when the identifier names its format; otherwise, <see langword="false"/>.</returns>
    public static bool IsPresent(JsonElement subjectIdentifier) =>
        subjectIdentifier.ValueKind == JsonValueKind.Object
        && subjectIdentifier.TryGetProperty(MemberName, out var format)
        && format.ValueKind == JsonValueKind.String
        && !format.ValueEquals(string.Empty);
}
