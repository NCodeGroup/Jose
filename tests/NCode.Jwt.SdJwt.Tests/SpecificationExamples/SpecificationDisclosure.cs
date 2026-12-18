// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

namespace NCode.Jwt.SdJwt.Tests.SpecificationExamples;

/// <summary>
/// A disclosure an RFC 9901 example publishes, as its data file gives it: its digest, its encoded form and its
/// contents, the JSON array it encodes. The specification gives some disclosures by their contents and digest alone,
/// and some encoded forms without their digest.
/// </summary>
/// <param name="entry">The data file's entry for the disclosure.</param>
internal sealed class SpecificationDisclosure(JsonElement entry)
{
    /// <summary>
    /// Gets the data file's entry for the disclosure.
    /// </summary>
    private JsonElement Entry { get; } = entry;

    /// <summary>
    /// Gets the base64url-encoded SHA-256 digest the specification gives for the disclosure, or
    /// <see langword="null"/> when it gives none.
    /// </summary>
    public string? Digest => GetString("digest");

    /// <summary>
    /// Gets the disclosure as the specification encodes it, or <see langword="null"/> when it gives the contents alone.
    /// </summary>
    public string? Encoded => GetString("disclosure");

    /// <summary>
    /// Gets the JSON array the disclosure encodes: a salt, a claim name and a value, or a salt and a value.
    /// </summary>
    public JsonElement Contents => Entry.GetProperty("contents");

    /// <summary>
    /// Gets the salt, the first element of <see cref="Contents"/>.
    /// </summary>
    public string Salt => Contents[0].GetString() ?? "";

    /// <summary>
    /// Gets the claim name of an object property's disclosure, the second of its three elements, or
    /// <see langword="null"/> for an array element's disclosure, which has two.
    /// </summary>
    public string? ClaimName => Contents.GetArrayLength() == 3 ? Contents[1].GetString() : null;

    /// <summary>
    /// Gets the disclosed value, the last element of <see cref="Contents"/>.
    /// </summary>
    public JsonElement Value => Contents[Contents.GetArrayLength() - 1];

    /// <summary>
    /// Gets the value of the named string member of the entry, or <see langword="null"/> when it has none.
    /// </summary>
    private string? GetString(string name) =>
        Entry.TryGetProperty(name, out var value) ? value.GetString() : null;
}
