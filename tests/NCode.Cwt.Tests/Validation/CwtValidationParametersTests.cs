// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt.Validation;
using NCode.Secrets.Keys;

namespace NCode.Cwt.Tests.Validation;

// The parameters copy each collection into an immutable array when it is set, so a change to the caller's
// collection afterwards changes nothing, and refuse a null one that isn't nullable (ADR-1680 decision 6).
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
    public void ValidAlgorithms_WhenSet_HoldsAnImmutableArray()
    {
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
        };

        Assert.IsType<ImmutableArray<int>>(parameters.ValidAlgorithms);
    }

    [Fact]
    public void ValidAlgorithms_WhenNull_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() =>
            new CwtValidationParameters { ValidAlgorithms = null!, ValidIssuers = [Issuer] }
        );
    }

    #endregion

    #region ValidIssuers Property Tests

    [Fact]
    public void ValidIssuers_WhenSet_HoldsAnImmutableArray()
    {
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
        };

        Assert.IsType<ImmutableArray<string>>(parameters.ValidIssuers);
    }

    #endregion

    #region ValidationKeys Property Tests

    [Fact]
    public async Task ValidationKeys_WhenSet_HoldsAnImmutableArray()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
            ValidationKeys = [host.EcPublicKey("one")],
        };

        Assert.IsType<ImmutableArray<SecretKey>>(parameters.ValidationKeys);
    }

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
