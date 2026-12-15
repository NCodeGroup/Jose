// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt.Issuance;

namespace NCode.Cwt.Tests.Issuance;

// The parameters copy each collection when it is set, so a change to the caller's collection afterwards changes
// nothing the issuer checks or writes, and refuse a null one (ADR-1680 decision 6 and ADR-1682).
public class CwtIssuanceParametersTests
{
    private const int PrivateClaimKey = -65537;

    private static CoseCredentials Credentials(CwtTestHost host) =>
        new(host.EcPrivateKey(), CoseAlgorithms.Es256);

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

        Assert.Equal(
            new CoseLabel(PrivateClaimKey),
            Assert.Single(parameters.AdditionalClaims).Key
        );
    }

    #endregion
}
