// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt.Validation;
using NCode.Secrets.Keys;

namespace NCode.Cwt.Tests.Validation;

// Each test changes the caller's collection after the parameters are built (ADR-1680 decision 6).
public class CwtValidationParametersTests
{
    private const string Issuer = "coap://as.example.com";
    private const int Es256 = CoseAlgorithmIdentifiers.Es256;

    #region ValidAlgorithms Property Tests

    [Fact]
    public void ValidAlgorithms_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        List<int> algorithms = [Es256];
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = algorithms,
            ValidIssuers = [Issuer],
        };

        algorithms.Add(CoseAlgorithmIdentifiers.HmacSha256);

        Assert.Equal(Es256, Assert.Single(parameters.ValidAlgorithms));
    }

    [Fact]
    public void ValidAlgorithms_WhenNull_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() =>
            new CwtValidationParameters { ValidAlgorithms = null!, ValidIssuers = [Issuer] }
        );
    }

    #endregion

    #region ValidationKeys Property Tests

    [Fact]
    public async Task ValidationKeys_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        await using var host = new CwtTestHost();
        var key = host.EcPublicKey("one");
        List<SecretKey> keys = [key];
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
            ValidationKeys = keys,
        };

        keys.Clear();

        Assert.NotNull(parameters.ValidationKeys);
        Assert.Same(key, Assert.Single(parameters.ValidationKeys));
    }

    #endregion

    #region RequiredClaims Property Tests

    [Fact]
    public void RequiredClaims_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        List<CoseLabel> claims = [CwtClaimKeys.Subject];
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
            RequiredClaims = claims,
        };

        claims.Clear();

        Assert.Equal(new CoseLabel(CwtClaimKeys.Subject), Assert.Single(parameters.RequiredClaims));
    }

    #endregion
}
