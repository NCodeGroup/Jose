// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Site.Reference;

public class JoseAlgorithmSpecificationsTests
{
    #region ByName Property Tests

    [AllAlgorithmsFact]
    public async Task ByName_WhenComparedWithTheRegisteredAlgorithms_NamesOnlyRegisteredOnes()
    {
        var eachPackage = await RegisteredAlgorithms.ReadEachPackageAsync(
            CancellationToken.None
        );
        var names = eachPackage[^1].Algorithms.Select(x => x.Name).ToHashSet();

        Assert.All(JoseAlgorithmSpecifications.ByName.Keys, algorithmName =>
            Assert.Contains(algorithmName, names)
        );
    }

    #endregion
}
