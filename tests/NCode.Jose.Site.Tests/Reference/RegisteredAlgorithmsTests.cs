// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose.Algorithms;
using NCode.Jose.Algorithms;

namespace NCode.Jose.Site.Reference;

public class RegisteredAlgorithmsTests
{
    #region ReadEachPackageAsync Tests

    [Fact]
    public async Task ReadEachPackageAsync_WhenTheEdDsaPackageIsAdded_RegistersEdDsa()
    {
        var eachPackage = await RegisteredAlgorithms.ReadEachPackageAsync(
            CancellationToken.None
        );

        Assert.Null(eachPackage[0].Find(AlgorithmType.DigitalSignature, "EdDSA"));
        Assert.NotNull(eachPackage[1].Find(AlgorithmType.DigitalSignature, "EdDSA"));
    }

    #endregion

    #region GetKnownCoseAlgorithms Tests

    [Fact]
    public void GetKnownCoseAlgorithms_WhenCalled_IncludesThoseNotRegisteredByDefault()
    {
        var known = RegisteredAlgorithms.GetKnownCoseAlgorithms();

        Assert.Contains(CoseAlgorithms.Rs256, known);
    }

    #endregion

    #region FindImplementation Tests

    [Fact]
    public async Task FindImplementation_WhenGivenACoseMac_FindsItsJoseHmac()
    {
        var eachPackage = await RegisteredAlgorithms.ReadEachPackageAsync(
            CancellationToken.None
        );

        var found = eachPackage[^1].FindImplementation(CoseAlgorithms.HmacSha256);

        Assert.Equal("HS256", found.Name);
    }

    [Fact]
    public async Task FindImplementation_WhenGivenAesCcm_FindsTheCoseOnlyAlgorithm()
    {
        var eachPackage = await RegisteredAlgorithms.ReadEachPackageAsync(
            CancellationToken.None
        );

        var found = eachPackage[^1]
            .FindImplementation(CoseAlgorithms.AesCcm16Tag64Key128);

        Assert.Equal("AES-CCM-16-64-128", found.Name);
        Assert.Null(eachPackage[^1].Find(found.Type, found.Name));
    }

    #endregion
}
