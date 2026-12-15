// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Site.Reference;

public class JoseAlgorithmSpecificationsTests
{
    #region ByCode Property Tests

    [AllAlgorithmsFact]
    public async Task ByCode_WhenComparedWithTheRegisteredAlgorithms_NamesOnlyRegisteredOnes()
    {
        var eachPackage = await RegisteredAlgorithms.ReadEachPackageAsync(
            CancellationToken.None
        );
        var codes = eachPackage[^1].Algorithms.Select(x => x.Code).ToHashSet();

        Assert.All(JoseAlgorithmSpecifications.ByCode.Keys, code =>
            Assert.Contains(code, codes)
        );
    }

    #endregion
}
