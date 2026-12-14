// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.StatusLists;

namespace NCode.Jose.Tests.StatusLists;

public class StatusListExceptionTests
{
    #region FailureCode Property Tests

    [Fact]
    public void FailureCode_WhenNotSet_IsInvalidStatusList()
    {
        var exception = new StatusListException("message");

        Assert.Equal(StatusListFailureCodes.InvalidStatusList, exception.FailureCode);
    }

    #endregion

    #region Constructor Tests

    [Fact]
    public void Constructor_WhenGivenAnInnerException_KeepsIt()
    {
        var inner = new InvalidOperationException("inner");

        var exception = new StatusListException("message", inner);

        Assert.Same(inner, exception.InnerException);
    }

    #endregion
}
