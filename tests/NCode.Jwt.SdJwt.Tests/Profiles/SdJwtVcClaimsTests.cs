// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jwt.SdJwt.Profiles;

namespace NCode.Jwt.SdJwt.Tests.Profiles;

// See ADR-1653 decisions 2 and 3.
public class SdJwtVcClaimsTests
{
    private const string CredentialType = "https://credentials.example/identity";

    /// <summary>
    /// Parses a JSON payload.
    /// </summary>
    /// <param name="json">The JSON text of the payload.</param>
    /// <returns>The root element.</returns>
    private static JsonElement Payload(string json) => JsonElement.Parse(json);

    #region IsCredentialProfile Tests

    [Fact]
    public void IsCredentialProfile_SdJwtVc_IsTrue()
    {
        Assert.True(SdJwtVcClaims.IsCredentialProfile(SdJwtProfiles.SdJwtVc));
    }

    [Fact]
    public void IsCredentialProfile_ProfileThatRequiresNoVct_IsFalse()
    {
        var profile = new SdJwtProfile("Other", "example+sd-jwt", ["kind"], []);

        Assert.False(SdJwtVcClaims.IsCredentialProfile(profile));
    }

    [Fact]
    public void IsCredentialProfile_NoProfile_IsFalse()
    {
        Assert.False(SdJwtVcClaims.IsCredentialProfile(null));
    }

    #endregion

    #region TryReadAliases Tests

    [Fact]
    public void TryReadAliases_Absent_IsTrueAndEmpty()
    {
        var payload = Payload("""{"vct":"https://credentials.example/identity"}""");

        var read = SdJwtVcClaims.TryReadAliases(payload, CredentialType, out var aliases);

        Assert.True(read);
        Assert.Empty(aliases);
    }

    [Fact]
    public void TryReadAliases_Strings_AreReadInOrder()
    {
        var payload = Payload("""{"aka_vcts":["urn:example:b","urn:example:a"]}""");

        var read = SdJwtVcClaims.TryReadAliases(payload, CredentialType, out var aliases);

        Assert.True(read);
        Assert.Equal(["urn:example:b", "urn:example:a"], aliases.ToArray());
    }

    [Theory]
    [InlineData("""{"aka_vcts":[]}""")]
    [InlineData("""{"aka_vcts":"urn:example:a"}""")]
    [InlineData("""{"aka_vcts":null}""")]
    [InlineData("""{"aka_vcts":["urn:example:a",1]}""")]
    [InlineData("""{"aka_vcts":[""]}""")]
    [InlineData("""{"aka_vcts":["https://credentials.example/identity"]}""")]
    public void TryReadAliases_Refused_IsFalse(string json)
    {
        var payload = Payload(json);

        var read = SdJwtVcClaims.TryReadAliases(payload, CredentialType, out var aliases);

        Assert.False(read);
        Assert.Empty(aliases);
    }

    #endregion

    #region TryReadIntegrity Tests

    [Fact]
    public void TryReadIntegrity_Absent_IsTrueAndNull()
    {
        var payload = Payload("""{"vct":"https://credentials.example/identity"}""");

        var read = SdJwtVcClaims.TryReadIntegrity(payload, out var integrity);

        Assert.True(read);
        Assert.Null(integrity);
    }

    [Fact]
    public void TryReadIntegrity_Expression_IsReturned()
    {
        var payload = Payload("""{"vct#integrity":"sha256-AAAA"}""");

        var read = SdJwtVcClaims.TryReadIntegrity(payload, out var integrity);

        Assert.True(read);
        Assert.Equal("sha256-AAAA", integrity);
    }

    [Theory]
    [InlineData("""{"vct#integrity":""}""")]
    [InlineData("""{"vct#integrity":"sha256"}""")]
    [InlineData("""{"vct#integrity":["sha256-AAAA"]}""")]
    [InlineData("""{"vct#integrity":null}""")]
    public void TryReadIntegrity_Refused_IsFalse(string json)
    {
        var payload = Payload(json);

        var read = SdJwtVcClaims.TryReadIntegrity(payload, out var integrity);

        Assert.False(read);
        Assert.Null(integrity);
    }

    #endregion
}
