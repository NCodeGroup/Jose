// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jwt.SdJwt.Digests;

namespace NCode.Jwt.SdJwt.Tests.SpecificationExamples;

/// <summary>
/// Proves the SD-JWT disclosures against the ones RFC 9901 publishes: each published disclosure parses to the salt,
/// claim name and value of its published contents, each published digest is the digest of its disclosure, and a
/// disclosure created from contents the specification gives in the compact JSON the package writes has the published
/// digest.
/// </summary>
public sealed class DisclosureSpecificationExampleTests
{
    /// <summary>
    /// Gets each published disclosure, by its data file and its index in the file.
    /// </summary>
    public static TheoryData<string, int> GetEncodedDisclosures() =>
        GetDisclosures(disclosure => disclosure.Encoded is not null);

    /// <summary>
    /// Gets each published disclosure whose digest the specification gives, by its data file and its index in the
    /// file.
    /// </summary>
    public static TheoryData<string, int> GetDigestedDisclosures() =>
        GetDisclosures(disclosure => disclosure is { Encoded: not null, Digest: not null });

    /// <summary>
    /// Gets each disclosure the specification gives by its contents and digest alone, by its data file and its index in
    /// the file.
    /// </summary>
    public static TheoryData<string, int> GetContentDisclosures() =>
        GetDisclosures(disclosure => disclosure.Encoded is null);

    /// <summary>
    /// Gets the disclosures of every example, read once.
    /// </summary>
    private static IReadOnlyList<SpecificationDisclosure> PublishedDisclosures { get; } =
    [
        .. SpecificationExample
            .ListFileNames()
            .SelectMany(fileName => SpecificationExample.Load(fileName).Disclosures),
    ];

    /// <summary>
    /// Gets the disclosures of every example that <paramref name="predicate"/> selects, by data file and index,
    /// reading each data file once.
    /// </summary>
    private static TheoryData<string, int> GetDisclosures(
        Func<SpecificationDisclosure, bool> predicate
    )
    {
        var data = new TheoryData<string, int>();
        foreach (var fileName in SpecificationExample.ListFileNames())
        {
            var disclosures = SpecificationExample.Load(fileName).Disclosures;
            for (var index = 0; index < disclosures.Count; index++)
            {
                if (predicate(disclosures[index]))
                    data.Add(fileName, index);
            }
        }

        return data;
    }

    #region Parse Tests

    [Theory]
    [MemberData(nameof(GetEncodedDisclosures))]
    public void Parse_WhenTheDisclosureIsPublished_ReadsThePublishedContents(
        string example,
        int index
    )
    {
        var published = SpecificationExample.Load(example).Disclosures[index];

        var disclosure = Disclosure.Parse(published.Encoded ?? "");

        Assert.Equal(published.Salt, disclosure.Salt);
        Assert.Equal(published.ClaimName, disclosure.ClaimName);
        Assert.True(JsonElement.DeepEquals(published.Value, disclosure.Value));
    }

    #endregion

    #region ComputeDigest Tests

    [Theory]
    [MemberData(nameof(GetDigestedDisclosures))]
    public void ComputeDigest_WhenTheDisclosureIsPublished_ReturnsThePublishedDigest(
        string example,
        int index
    )
    {
        var published = SpecificationExample.Load(example).Disclosures[index];
        var disclosure = Disclosure.Parse(published.Encoded ?? "");

        var digest = disclosure.ComputeDigest(SdJwtDigestAlgorithms.Sha256);

        Assert.Equal(published.Digest, digest);
    }

    #endregion

    #region Create Tests

    [Theory]
    [MemberData(nameof(GetContentDisclosures))]
    public void Create_WhenTheContentsArePublished_HasThePublishedDigest(string example, int index)
    {
        var published = SpecificationExample.Load(example).Disclosures[index];

        var disclosure = published.ClaimName is { } claimName
            ? Disclosure.Create(published.Salt, claimName, published.Value)
            : Disclosure.Create(published.Salt, published.Value);

        Assert.Equal(published.Digest, disclosure.ComputeDigest(SdJwtDigestAlgorithms.Sha256));
    }

    #endregion

    #region SpecVectors Tests

    [Theory]
    [InlineData(SpecVectors.FamilyNameDisclosure, SpecVectors.FamilyNameDigest)]
    [InlineData(SpecVectors.EmailDisclosure, SpecVectors.EmailDigest)]
    [InlineData(SpecVectors.NationalityDisclosure, SpecVectors.NationalityDigest)]
    public void SpecVectors_EachDisclosure_IsPublishedWithItsDigest(string encoded, string digest)
    {
        Assert.Contains(PublishedDisclosures, disclosure =>
            disclosure.Encoded == encoded && disclosure.Digest == digest
        );
    }

    #endregion
}
