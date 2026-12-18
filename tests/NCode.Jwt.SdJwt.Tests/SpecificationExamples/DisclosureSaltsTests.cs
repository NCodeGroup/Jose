// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jwt.SdJwt.Digests;

namespace NCode.Jwt.SdJwt.Tests.SpecificationExamples;

/// <summary>
/// Proves that <see cref="DisclosureSalts"/> writes a payload in the canonical form the issuance examples compare: the
/// digest of a known disclosure as its salt, without decoys, with each <c>_sd</c> array and each object's members
/// sorted.
/// </summary>
public sealed class DisclosureSaltsTests
{
    /// <summary>
    /// Gets a disclosure of an object property, whose salt is <c>salt-b</c>.
    /// </summary>
    private static Disclosure Property { get; } =
        Disclosure.Create("salt-b", "name", JsonElement.Parse("\"Alice\""));

    /// <summary>
    /// Gets a disclosure of an array element, whose salt is <c>salt-a</c>.
    /// </summary>
    private static Disclosure Element { get; } =
        Disclosure.Create("salt-a", JsonElement.Parse("\"DE\""));

    /// <summary>
    /// Gets the salts of <see cref="Property"/> and <see cref="Element"/>.
    /// </summary>
    private static DisclosureSalts Salts { get; } = DisclosureSalts.Create([Property, Element]);

    /// <summary>
    /// Gets the SHA-256 digest of a disclosure.
    /// </summary>
    private static string Digest(Disclosure disclosure) =>
        disclosure.ComputeDigest(SdJwtDigestAlgorithms.Sha256);

    #region Canonicalize Tests

    [Fact]
    public void Canonicalize_WhenTheSdArrayNamesDisclosures_WritesTheirSaltsInOrder()
    {
        var payload = JsonElement.Parse(
            $$"""{"_sd":["{{Digest(Property)}}","{{Digest(Element)}}"]}"""
        );

        var canonical = Salts.Canonicalize(payload);

        Assert.Equal("""{"_sd":["salt-a","salt-b"]}""", canonical);
    }

    [Fact]
    public void Canonicalize_WhenAnArrayElementIsAPlaceholder_WritesThePlaceholderOfItsSalt()
    {
        var payload = JsonElement.Parse($$"""{"n":["US",{"...":"{{Digest(Element)}}"}]}""");

        var canonical = Salts.Canonicalize(payload);

        Assert.Equal("""{"n":["US",{"...":"salt-a"}]}""", canonical);
    }

    [Fact]
    public void Canonicalize_WhenADigestNamesNoDisclosure_LeavesItOut()
    {
        const string decoy = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        var payload = JsonElement.Parse(
            $$"""{"_sd":["{{decoy}}","{{Digest(Property)}}"],"n":[{"...":"{{decoy}}"},"US"]}"""
        );

        var canonical = Salts.Canonicalize(payload);

        Assert.Equal("""{"_sd":["salt-b"],"n":["US"]}""", canonical);
    }

    [Fact]
    public void Canonicalize_WhenTheMembersAreInAnotherOrder_SortsThemByName()
    {
        var payload = JsonElement.Parse("""{"sub":"x","address":{"region":"r","country":"c"}}""");

        var canonical = Salts.Canonicalize(payload);

        Assert.Equal("""{"address":{"country":"c","region":"r"},"sub":"x"}""", canonical);
    }

    [Fact]
    public void Canonicalize_WhenTheValueIsAScalar_WritesIt()
    {
        var value = JsonElement.Parse("1570000000");

        var canonical = Salts.Canonicalize(value);

        Assert.Equal("1570000000", canonical);
    }

    #endregion
}
