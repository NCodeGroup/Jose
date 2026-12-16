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
        var registered = all.CoseBindings.Select(x => x.Algorithm.Identifier).ToHashSet();

        Assert.All(NotSupportedAlgorithms.Entries, entry =>
        {
            Assert.Null(
                entry.JoseName is { } algorithmName
                    ? all.Find(entry.JoseType, algorithmName)
                    : null
            );
            Assert.DoesNotContain(entry.CoseIdentifiers, registered.Contains);
        });
    }

    [Fact]
    public void Entries_WhenComparedWithTheCoseDescriptors_NameNoneOfThem()
    {
        var known = RegisteredAlgorithms
            .GetKnownCoseAlgorithms()
            .Select(x => x.Identifier)
            .ToHashSet();

        Assert.All(NotSupportedAlgorithms.Entries, entry =>
            Assert.DoesNotContain(entry.CoseIdentifiers, known.Contains)
        );
    }

    #endregion
}
