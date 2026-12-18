// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using System.Text.Json.Nodes;
using NCode.Jose;
using NCode.Jwt.SdJwt.Digests;

namespace NCode.Jwt.SdJwt.Tests.SpecificationExamples;

/// <summary>
/// The salts of an SD-JWT's disclosures by their SHA-256 digests, which write the SD-JWT's payload, or a value one of
/// its disclosures discloses, in a canonical form: two SD-JWTs issued from the same claims with the same salts write
/// the same form, whatever bytes their disclosures encode. Each digest of one of the disclosures is written as its
/// salt, each other digest, a decoy, is left out, each <c>_sd</c> array is sorted, and each object's members are
/// sorted by name.
/// </summary>
internal sealed class DisclosureSalts
{
    /// <summary>
    /// Initializes the salts from the salt of each disclosure by its digest.
    /// </summary>
    private DisclosureSalts(Dictionary<string, string> saltsByDigest) =>
        SaltsByDigest = saltsByDigest;

    /// <summary>
    /// Gets the salt of each disclosure by its digest.
    /// </summary>
    private Dictionary<string, string> SaltsByDigest { get; }

    /// <summary>
    /// Creates the salts of the given disclosures by their SHA-256 digests.
    /// </summary>
    public static DisclosureSalts Create(IEnumerable<Disclosure> disclosures) =>
        new(
            disclosures.ToDictionary(
                disclosure => disclosure.ComputeDigest(SdJwtDigestAlgorithms.Sha256),
                disclosure => disclosure.Salt,
                StringComparer.Ordinal
            )
        );

    /// <summary>
    /// Writes a payload or a disclosed value in the canonical form, as compact JSON.
    /// </summary>
    public string Canonicalize(JsonElement element) => Rewrite(element)?.ToJsonString() ?? "null";

    /// <summary>
    /// Rewrites an element in the canonical form.
    /// </summary>
    private JsonNode? Rewrite(JsonElement element) =>
        element.ValueKind switch
        {
            JsonValueKind.Object => RewriteObject(element),
            JsonValueKind.Array => RewriteArray(element),
            _ => JsonSerializer.SerializeToNode(element),
        };

    /// <summary>
    /// Rewrites an object with its members sorted by name and its <c>_sd</c> array as the sorted salts of the
    /// disclosures it names.
    /// </summary>
    private JsonObject RewriteObject(JsonElement element)
    {
        var rewritten = new JsonObject();
        foreach (
            var member in element.EnumerateObject().OrderBy(m => m.Name, StringComparer.Ordinal)
        )
        {
            rewritten[member.Name] = member.NameEquals(JoseClaimNames.Payload.Sd)
                ? RewriteDigests(member.Value)
                : Rewrite(member.Value);
        }

        return rewritten;
    }

    /// <summary>
    /// Rewrites an array with each placeholder of a known disclosure as a placeholder of its salt, leaving out each
    /// placeholder of a decoy.
    /// </summary>
    private JsonArray RewriteArray(JsonElement element)
    {
        var rewritten = new JsonArray();
        foreach (var item in element.EnumerateArray())
        {
            if (!TryGetPlaceholderDigest(item, out var digest))
                rewritten.Add(Rewrite(item));
            else if (SaltsByDigest.TryGetValue(digest, out var salt))
                rewritten.Add(new JsonObject { [JoseClaimNames.Payload.SdArrayElement] = salt });
        }

        return rewritten;
    }

    /// <summary>
    /// Rewrites an <c>_sd</c> array as the sorted salts of the disclosures its digests name, leaving out each decoy.
    /// </summary>
    private JsonArray RewriteDigests(JsonElement digests)
    {
        var salts = digests
            .EnumerateArray()
            .Select(digest =>
                SaltsByDigest.TryGetValue(digest.GetString() ?? "", out var salt) ? salt : null
            )
            .OfType<string>()
            .Order(StringComparer.Ordinal);
        return [.. salts.Select(salt => JsonValue.Create(salt))];
    }

    /// <summary>
    /// Tries to get the digest of an array element's placeholder, an object whose one member is <c>...</c>.
    /// </summary>
    private static bool TryGetPlaceholderDigest(JsonElement item, out string digest)
    {
        digest = "";
        if (
            item.ValueKind != JsonValueKind.Object
            || item.GetPropertyCount() != 1
            || !item.TryGetProperty(JoseClaimNames.Payload.SdArrayElement, out var value)
        )
            return false;

        digest = value.GetString() ?? "";
        return true;
    }
}
