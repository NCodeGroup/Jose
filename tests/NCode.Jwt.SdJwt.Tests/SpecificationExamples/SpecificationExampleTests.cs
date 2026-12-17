// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Buffers;
using NCode.Jwk;
using NCode.Secrets.Keys;

namespace NCode.Jwt.SdJwt.Tests.SpecificationExamples;

/// <summary>
/// Proves that <see cref="SpecificationExample"/> reads a data file, its members and the key its JWK holds.
/// </summary>
public sealed class SpecificationExampleTests
{
    #region ListFileNames Tests

    [Fact]
    public void ListFileNames_WhenTheFolderHoldsDataFiles_ListsThemInOrdinalOrder()
    {
        var fileNames = SpecificationExample.ListFileNames();

        Assert.Contains("rfc9901-section-5.json", fileNames);
        Assert.Equal(fileNames.Order(StringComparer.Ordinal), fileNames);
    }

    [Fact]
    public void ListFileNames_EveryListedFile_IsNamedInTheReadme()
    {
        var readme = File.ReadAllText(
            Path.Combine(SpecificationExample.FolderPath, "README.md"),
            SecureEncoding.UTF8
        );

        Assert.All(SpecificationExample.ListFileNames(), fileName =>
            Assert.Contains($"`{fileName}`", readme, StringComparison.Ordinal)
        );
    }

    #endregion

    #region Load Tests

    [Fact]
    public void Load_WhenTheFileIsAnExample_ReadsItsObject()
    {
        var example = SpecificationExample.Load("rfc9901-section-5.json");

        Assert.Equal("rfc9901-section-5.json", example.FileName);
        Assert.Equal("Section 5", example.Root.GetProperty("section").GetString());
    }

    #endregion

    #region CreatePublicKey Tests

    [Fact]
    public async Task CreatePublicKey_WhenTheJwkIsAPublicEcKey_ImportsItsPublicKey()
    {
        await using var host = new SdJwtTestHost();
        var jwk = SpecificationExample.Load("rfc9901-appendix-a.5.json").Keys[0];

        var secretKey = SpecificationExample.CreatePublicKey(host.ServiceProvider, jwk);

        var exported = host.ExportPublicJwk(secretKey);
        Assert.Equal(
            jwk.GetProperty(JsonWebKeyParameterNames.X).GetString(),
            exported.AsElement().GetProperty(JsonWebKeyParameterNames.X).GetString()
        );
        Assert.False(Assert.IsAssignableFrom<AsymmetricSecretKey>(secretKey).HasPrivateKey);
    }

    [Fact]
    public async Task CreatePublicKey_WhenTheKeyTypeIsNotRegistered_ThrowsNotSupportedException()
    {
        await using var host = new SdJwtTestHost();
        var jwk = JsonElement.Parse("""{"kty":"XYZ"}""");

        var exception = Assert.Throws<NotSupportedException>(() =>
            SpecificationExample.CreatePublicKey(host.ServiceProvider, jwk)
        );

        Assert.Equal("The key type 'XYZ' is not supported.", exception.Message);
    }

    #endregion

    #region Keys Property Tests

    [Fact]
    public void Keys_WhenAnEntryNamesADataFile_ReadsThatFilesKeys()
    {
        var example = SpecificationExample.Parse(
            "x.json",
            """{"keys":[{"kty":"EC","x":"AA"},"rfc9901-appendix-a.5.json"]}"""
        );

        Assert.Equal(
            ["AA", "b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ"],
            example.Keys.Select(key => key.GetProperty("x").GetString())
        );
    }

    [Fact]
    public void Keys_WhenReadTwice_ReturnsTheSameList()
    {
        var example = SpecificationExample.Load("rfc9901-section-5.json");

        Assert.Same(example.Keys, example.Keys);
    }

    #endregion

    #region Claims Property Tests

    [Fact]
    public void Claims_WhenTheMemberIsMissing_IsNull()
    {
        var example = SpecificationExample.Parse("x.json", "{}");

        Assert.Null(example.Claims);
    }

    [Fact]
    public void Claims_WhenTheMemberIsAnObject_IsThatObject()
    {
        var example = SpecificationExample.Parse("x.json", """{"claims":{"sub":"x"}}""");

        Assert.Equal("x", example.Claims?.GetProperty("sub").GetString());
    }

    #endregion

    #region DisclosablePaths Property Tests

    [Fact]
    public void DisclosablePaths_WhenRead_ListsThePointersInOrder()
    {
        var example = SpecificationExample.Parse(
            "x.json",
            """{"disclosablePaths":["/b","/a/0"]}"""
        );

        Assert.Equal(["/b", "/a/0"], example.DisclosablePaths);
    }

    #endregion

    #region Payload Property Tests

    [Fact]
    public void Payload_WhenRead_IsThePayloadObject()
    {
        var example = SpecificationExample.Parse("x.json", """{"payload":{"iss":"x"}}""");

        Assert.Equal("x", example.Payload.GetProperty("iss").GetString());
    }

    #endregion

    #region Disclosures Property Tests

    [Fact]
    public void Disclosures_WhenTheMemberIsMissing_IsEmpty()
    {
        var example = SpecificationExample.Parse("x.json", "{}");

        Assert.Empty(example.Disclosures);
    }

    [Fact]
    public void Disclosures_WhenRead_ReadsEachEntryInOrder()
    {
        var example = SpecificationExample.Parse(
            "x.json",
            """{"disclosures":[{"contents":["s1","v"]},{"contents":["s2","v"]}]}"""
        );

        Assert.Equal(["s1", "s2"], example.Disclosures.Select(disclosure => disclosure.Salt));
    }

    [Fact]
    public void Disclosures_WhenReadTwice_ReturnsTheSameList()
    {
        var example = SpecificationExample.Load("rfc9901-section-5.json");

        Assert.Same(example.Disclosures, example.Disclosures);
    }

    #endregion

    #region SdJwt Property Tests

    [Fact]
    public void SdJwt_WhenTheMemberIsMissing_IsNull()
    {
        var example = SpecificationExample.Parse("x.json", "{}");

        Assert.Null(example.SdJwt);
    }

    [Fact]
    public void SdJwt_WhenTheMemberIsAString_IsThatString()
    {
        var example = SpecificationExample.Parse("x.json", """{"sdJwt":"a.b.c~"}""");

        Assert.Equal("a.b.c~", example.SdJwt);
    }

    #endregion

    #region Presentation Property Tests

    [Fact]
    public void Presentation_WhenTheMemberIsMissing_IsNull()
    {
        var example = SpecificationExample.Parse("x.json", "{}");

        Assert.Null(example.Presentation);
    }

    [Fact]
    public void Presentation_WhenTheMemberIsAString_IsThatString()
    {
        var example = SpecificationExample.Parse("x.json", """{"presentation":"a.b.c~d.e.f"}""");

        Assert.Equal("a.b.c~d.e.f", example.Presentation);
    }

    #endregion

    #region KeyBinding Property Tests

    [Fact]
    public void KeyBinding_WhenTheMemberIsMissing_IsNull()
    {
        var example = SpecificationExample.Parse("x.json", "{}");

        Assert.Null(example.KeyBinding);
    }

    [Fact]
    public void KeyBinding_WhenTheMemberIsAnObject_IsThatObject()
    {
        var example = SpecificationExample.Parse("x.json", """{"keyBinding":{"nonce":"n"}}""");

        Assert.Equal("n", example.KeyBinding?.GetProperty("nonce").GetString());
    }

    #endregion

    #region ProcessedPayload Property Tests

    [Fact]
    public void ProcessedPayload_WhenRead_IsTheObject()
    {
        var example = SpecificationExample.Parse("x.json", """{"processedPayload":{"sub":"x"}}""");

        Assert.Equal("x", example.ProcessedPayload.GetProperty("sub").GetString());
    }

    #endregion
}
