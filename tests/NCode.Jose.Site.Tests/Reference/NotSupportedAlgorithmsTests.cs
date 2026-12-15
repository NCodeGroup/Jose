// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Site.Reference;

public class NotSupportedAlgorithmsTests
{
    #region Entries Property Tests

    [Fact]
    public async Task Entries_WhenComparedWithTheRegisteredAlgorithms_NameNoneOfThem()
    {
        var eachPackage = await RegisteredAlgorithms.ReadEachPackageAsync(
            CancellationToken.None
        );
        var all = eachPackage[^1];
        var known = RegisteredAlgorithms
            .GetKnownCoseAlgorithms()
            .Select(x => x.Identifier)
            .ToHashSet();

        Assert.All(NotSupportedAlgorithms.Entries, entry =>
        {
            Assert.Null(
                entry.JoseCode is { } code ? all.Find(entry.JoseType, code) : null
            );
            Assert.DoesNotContain(entry.CoseIdentifiers, known.Contains);
        });
    }

    #endregion
}
