// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Site.Reference;

public class PlatformFeaturesTests
{
    #region CreateTable Tests

    [AllAlgorithmsFact]
    public async Task CreateTable_WhenEveryPackageIsRegistered_NamesMlDsaAlgorithms()
    {
        var eachPackage = await RegisteredAlgorithms.ReadEachPackageAsync(
            CancellationToken.None
        );

        var table = PlatformFeatures.CreateTable(eachPackage[^1]);

        Assert.Contains(
            "| ML-DSA | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`<br />"
                + "COSE `-48`, `-49`, `-50` |",
            table,
            StringComparison.Ordinal
        );
    }

    [AllAlgorithmsFact]
    public async Task CreateTable_WhenEveryPackageIsRegistered_NamesSecp256k1Algorithms()
    {
        var eachPackage = await RegisteredAlgorithms.ReadEachPackageAsync(
            CancellationToken.None
        );

        var table = PlatformFeatures.CreateTable(eachPackage[^1]);

        Assert.Contains(
            "| secp256k1 | `ES256K`<br />COSE `-47` |",
            table,
            StringComparison.Ordinal
        );
    }

    #endregion
}
