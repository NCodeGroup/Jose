// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using NCode.Jwt.Encoding;

namespace NCode.Jwt.Tests.Encoding;

// The parameters copy each collection when it is set (ADR-1686).
public sealed class JwtEncodingParametersTests
{
    #region ExtraPayloadClaims Property Tests

    [Fact]
    public void ExtraPayloadClaims_WhenTheCallersDictionaryChanges_KeepsTheClaimsItWasGiven()
    {
        var claims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["given_name"] = "John",
        };
        var parameters = new JwtEncodingParameters { ExtraPayloadClaims = claims };

        claims["family_name"] = "Doe";

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal("given_name", Assert.Single(parameters.ExtraPayloadClaims).Key);
    }

    [Fact]
    public void ExtraPayloadClaims_WhenSet_KeepsTheCallersOrder()
    {
        var claims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["zeta"] = 1,
            ["alpha"] = 2,
            ["mid"] = 3,
        };
        var parameters = new JwtEncodingParameters { ExtraPayloadClaims = claims };

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal(["zeta", "alpha", "mid"], parameters.ExtraPayloadClaims.Keys);
    }

    #endregion

    #region ExtraSignatureHeaderClaims Property Tests

    [Fact]
    public void ExtraSignatureHeaderClaims_WhenTheCallersDictionaryChanges_KeepsTheClaimsItWasGiven()
    {
        var claims = new Dictionary<string, object>(StringComparer.Ordinal) { ["x5t#S256"] = "x" };
        var parameters = new JwtEncodingParameters { ExtraSignatureHeaderClaims = claims };

        claims["late"] = "y";

        Assert.NotNull(parameters.ExtraSignatureHeaderClaims);
        Assert.Equal("x5t#S256", Assert.Single(parameters.ExtraSignatureHeaderClaims).Key);
    }

    [Fact]
    public void ExtraSignatureHeaderClaims_WhenSet_KeepsTheCallersOrder()
    {
        var claims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["zeta"] = 1,
            ["alpha"] = 2,
            ["mid"] = 3,
        };
        var parameters = new JwtEncodingParameters { ExtraSignatureHeaderClaims = claims };

        Assert.NotNull(parameters.ExtraSignatureHeaderClaims);
        Assert.Equal(["zeta", "alpha", "mid"], parameters.ExtraSignatureHeaderClaims.Keys);
    }

    #endregion

    #region ExtraEncryptionHeaderClaims Property Tests

    [Fact]
    public void ExtraEncryptionHeaderClaims_WhenTheCallersDictionaryChanges_KeepsTheClaimsItWasGiven()
    {
        var claims = new Dictionary<string, object>(StringComparer.Ordinal) { ["x5t#S256"] = "x" };
        var parameters = new JwtEncodingParameters { ExtraEncryptionHeaderClaims = claims };

        claims["late"] = "y";

        Assert.NotNull(parameters.ExtraEncryptionHeaderClaims);
        Assert.Equal("x5t#S256", Assert.Single(parameters.ExtraEncryptionHeaderClaims).Key);
    }

    [Fact]
    public void ExtraEncryptionHeaderClaims_WhenSet_KeepsTheCallersOrder()
    {
        var claims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["zeta"] = 1,
            ["alpha"] = 2,
            ["mid"] = 3,
        };
        var parameters = new JwtEncodingParameters { ExtraEncryptionHeaderClaims = claims };

        Assert.NotNull(parameters.ExtraEncryptionHeaderClaims);
        Assert.Equal(["zeta", "alpha", "mid"], parameters.ExtraEncryptionHeaderClaims.Keys);
    }

    #endregion

    #region SubjectClaims Property Tests

    [Fact]
    public void SubjectClaims_WhenTheCallersListChanges_KeepsTheClaimsItWasGiven()
    {
        List<Claim> claims = [new("sub", "alice")];
        var parameters = new JwtEncodingParameters { SubjectClaims = claims };

        claims.Add(new Claim("name", "Alice"));

        Assert.NotNull(parameters.SubjectClaims);
        Assert.Equal("sub", Assert.Single(parameters.SubjectClaims).Type);
    }

    #endregion
}
