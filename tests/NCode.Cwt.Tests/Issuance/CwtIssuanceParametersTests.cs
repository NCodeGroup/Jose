// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt.Issuance;

namespace NCode.Cwt.Tests.Issuance;

// The parameters copy each collection when it is set, so a change to the caller's collection afterwards changes
// nothing the issuer checks or writes, and refuse a null one (ADR-1680 decision 6 and ADR-1683).
public class CwtIssuanceParametersTests
{
    /// <summary>
    /// An audience of the tokens the tests describe.
    /// </summary>
    private const string Audience = "coap://light.example.com";

    /// <summary>
    /// A claim key from the private use range, which the library gives no meaning.
    /// </summary>
    private const int PrivateClaimKey = -65537;

    /// <summary>
    /// The message of the exception that refuses a null collection, which the accessor reports for its value parameter.
    /// </summary>
    private const string NullValueMessage = "Value cannot be null. (Parameter 'value')";

    /// <summary>
    /// Creates the ES256 credentials that sign the tokens the tests describe.
    /// </summary>
    /// <param name="host">The test host that owns the keys.</param>
    /// <returns>The credentials.</returns>
    private static CoseCredentials Credentials(CwtTestHost host) =>
        new(host.EcPrivateKey(), CoseAlgorithms.Es256);

    #region Audiences Property Tests

    [Fact]
    public async Task Audiences_WhenSet_HoldsAnImmutableArray()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtIssuanceParameters
        {
            Credentials = Credentials(host),
            Audiences = [Audience],
        };

        Assert.IsType<ImmutableArray<string>>(parameters.Audiences);
    }

    [Fact]
    public async Task Audiences_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        await using var host = new CwtTestHost();
        List<string> audiences = [Audience];
        var parameters = new CwtIssuanceParameters
        {
            Credentials = Credentials(host),
            Audiences = audiences,
        };

        audiences.Add("coap://other.example.com");

        Assert.Equal(Audience, Assert.Single(parameters.Audiences));
    }

    [Fact]
    public async Task Audiences_WhenNull_ThrowsArgumentNullException()
    {
        await using var host = new CwtTestHost();
        var credentials = Credentials(host);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CwtIssuanceParameters { Credentials = credentials, Audiences = null! }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion

    #region AdditionalClaims Property Tests

    [Fact]
    public async Task AdditionalClaims_WhenTheCallersDictionaryChanges_KeepsTheClaimsItWasGiven()
    {
        await using var host = new CwtTestHost();
        Dictionary<CoseLabel, CoseValue> claims = new()
        {
            [PrivateClaimKey] = CoseValue.FromTextString("private"),
        };
        var parameters = new CwtIssuanceParameters
        {
            Credentials = Credentials(host),
            AdditionalClaims = claims,
        };

        claims[CwtClaimKeys.Issuer] = CoseValue.FromTextString("coap://forged.example.com");

        var claim = Assert.Single(parameters.AdditionalClaims);
        Assert.Equal(new CoseLabel(PrivateClaimKey), claim.Key);
    }

    [Fact]
    public async Task AdditionalClaims_WhenSet_HoldsAnImmutableDictionary()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtIssuanceParameters
        {
            Credentials = Credentials(host),
            AdditionalClaims = new Dictionary<CoseLabel, CoseValue>
            {
                [PrivateClaimKey] = CoseValue.FromTextString("private"),
            },
        };

        Assert.IsType<ImmutableDictionary<CoseLabel, CoseValue>>(parameters.AdditionalClaims);
    }

    [Fact]
    public async Task AdditionalClaims_WhenNull_ThrowsArgumentNullException()
    {
        await using var host = new CwtTestHost();
        var credentials = Credentials(host);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CwtIssuanceParameters { Credentials = credentials, AdditionalClaims = null! }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion

    #region HeaderClaims Property Tests

    [Fact]
    public async Task HeaderClaims_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        await using var host = new CwtTestHost();
        List<CoseLabel> headerClaims = [CwtClaimKeys.Issuer];
        var parameters = new CwtIssuanceParameters
        {
            Credentials = Credentials(host),
            HeaderClaims = headerClaims,
        };

        headerClaims.Add(CwtClaimKeys.Subject);

        Assert.Equal(new CoseLabel(CwtClaimKeys.Issuer), Assert.Single(parameters.HeaderClaims));
    }

    [Fact]
    public async Task HeaderClaims_WhenNull_ThrowsArgumentNullException()
    {
        await using var host = new CwtTestHost();
        var credentials = Credentials(host);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CwtIssuanceParameters { Credentials = credentials, HeaderClaims = null! }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion
}
