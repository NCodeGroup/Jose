// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Tests;

// The signature, encryption and recipient parameters copy their header members in the caller's order (ADR-1686).
public sealed class HeaderDictionariesTests
{
    #region CopyInOrder Tests

    [Fact]
    public void CopyInOrder_WhenNull_ReturnsNull()
    {
        var copy = HeaderDictionaries.CopyInOrder(null);

        Assert.Null(copy);
    }

    [Fact]
    public void CopyInOrder_WhenSet_KeepsTheCallersOrder()
    {
        var members = new Dictionary<string, object>
        {
            ["zeta"] = "z",
            ["alpha"] = "a",
            ["mid"] = "m",
        };

        var copy = HeaderDictionaries.CopyInOrder(members);

        Assert.NotNull(copy);
        Assert.Equal<string>(["zeta", "alpha", "mid"], copy.Keys);
    }

    [Fact]
    public void CopyInOrder_WhenTheCallerChangesItsDictionary_KeepsTheCopy()
    {
        var members = new Dictionary<string, object> { ["foo"] = "bar" };

        var copy = HeaderDictionaries.CopyInOrder(members);
        members.Add("late", "x");

        Assert.NotNull(copy);
        Assert.False(copy.ContainsKey("late"));
    }

    #endregion
}
