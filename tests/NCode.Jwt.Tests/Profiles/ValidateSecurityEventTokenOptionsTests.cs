// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Profiles;

namespace NCode.Jwt.Tests.Profiles;

// The options copy each collection when it is set (ADR-1686).
public sealed class ValidateSecurityEventTokenOptionsTests
{
    /// <summary>
    /// An event type URI that the security event token must hold.
    /// </summary>
    private const string EventType =
        "https://schemas.openid.net/secevent/caep/event-type/session-revoked";

    /// <summary>
    /// An event type URI that a test adds to the caller's list after it is given.
    /// </summary>
    private const string LateEventType =
        "https://schemas.openid.net/secevent/risc/event-type/account-disabled";

    #region RequiredEventTypes Property Tests

    [Fact]
    public void RequiredEventTypes_WhenTheCallersListChanges_KeepsTheEventTypesItWasGiven()
    {
        List<string> eventTypes = [EventType];
        var options = new ValidateSecurityEventTokenOptions { RequiredEventTypes = eventTypes };

        eventTypes.Add(LateEventType);

        Assert.NotNull(options.RequiredEventTypes);
        Assert.Equal(EventType, Assert.Single(options.RequiredEventTypes));
    }

    #endregion
}
