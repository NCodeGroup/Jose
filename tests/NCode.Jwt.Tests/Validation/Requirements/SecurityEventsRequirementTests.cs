// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1643 decision 5 and ADR-1644.
public sealed class SecurityEventsRequirementTests
{
    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTheEventTypesAreNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new SecurityEventsRequirement(null!)
        );

        Assert.Equal("requiredEventTypes", exception.ParamName);
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    public void Constructor_WhenAnEventTypeIsNullOrEmpty_ThrowsArgumentException(string? eventType)
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            new SecurityEventsRequirement(["urn:example:event:a", eventType!])
        );

        Assert.Equal("requiredEventTypes", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheEventTypesEmptyAfterOneRead_KeepsTheTypesOfThatRead()
    {
        const string eventType = "urn:example:event:a";
        var eventTypes = new EmptiedAfterOneReadCollection(eventType);

        var requirement = new SecurityEventsRequirement(eventTypes);

        Assert.Equal([eventType], requirement.RequiredEventTypes);
    }

    #endregion

    #region RequiredEventTypes Property Tests

    [Fact]
    public void RequiredEventTypes_WhenTheSourceChangesAfterConstruction_KeepsTheTypesGiven()
    {
        List<string> eventTypes = ["urn:example:event:a"];
        var requirement = new SecurityEventsRequirement(eventTypes);

        eventTypes.Add("urn:example:event:b");

        var holdsTheAddedType = requirement.RequiredEventTypes.Contains("urn:example:event:b");

        Assert.False(holdsTheAddedType, "The requirement shares the source collection.");
    }

    #endregion
}
