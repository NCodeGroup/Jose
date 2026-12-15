// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Site.Reference;

public class CoseAlgorithmSpecificationsTests
{
    #region ByIdentifier Property Tests

    [Fact]
    public void ByIdentifier_WhenComparedWithCoseAlgorithms_NamesOnlyTheirIdentifiers()
    {
        var identifiers = RegisteredAlgorithms
            .GetKnownCoseAlgorithms()
            .Select(x => x.Identifier)
            .ToHashSet();

        Assert.All(CoseAlgorithmSpecifications.ByIdentifier.Keys, identifier =>
            Assert.Contains(identifier, identifiers)
        );
    }

    #endregion
}
