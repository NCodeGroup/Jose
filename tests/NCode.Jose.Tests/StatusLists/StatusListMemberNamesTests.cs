// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.StatusLists;

namespace NCode.Jose.Tests.StatusLists;

public class StatusListMemberNamesTests
{
    #region MemberName Tests

    // draft-ietf-oauth-status-list-21 §4.2 (bits, lst) and §6.2 (status_list, idx, uri): the wire names, written as
    // literals on purpose.
    [Theory]
    [InlineData(StatusListMemberNames.StatusList, "status_list")]
    [InlineData(StatusListMemberNames.Bits, "bits")]
    [InlineData(StatusListMemberNames.Lst, "lst")]
    [InlineData(StatusListMemberNames.Idx, "idx")]
    [InlineData(StatusListMemberNames.Uri, "uri")]
    public void MemberName_WhenCompared_EqualsTheDraftsWireName(string actual, string expected)
    {
        Assert.Equal(expected, actual);
    }

    #endregion
}
