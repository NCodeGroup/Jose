// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections;
using NCode.Jose;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

public sealed class ClaimValueRequirementTests
{
    /// <summary>
    /// A collection that yields its values on its first read and is empty from then on, as a collection that another
    /// thread empties between two reads is, so that a check of the caller's collection and a check of a copy disagree.
    /// </summary>
    /// <param name="values">The values the first read yields.</param>
    private sealed class EmptiedAfterOneReadCollection(params string[] values)
        : IReadOnlyCollection<string>
    {
        /// <summary>
        /// Gets the values the next read yields.
        /// </summary>
        private List<string> Values { get; } = [.. values];

        /// <inheritdoc />
        public int Count => Values.Count;

        /// <inheritdoc />
        public IEnumerator<string> GetEnumerator()
        {
            string[] read = [.. Values];
            Values.Clear();
            return ((IEnumerable<string>)read).GetEnumerator();
        }

        /// <inheritdoc />
        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTheClaimNameIsNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new ClaimValueRequirement(null!, usePayload: true, allowCollection: false, ["24400320"])
        );

        Assert.Equal("claimName", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheClaimNameIsEmpty_ThrowsArgumentException()
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            new ClaimValueRequirement("", usePayload: true, allowCollection: false, ["24400320"])
        );

        Assert.Equal("claimName", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheValidValuesAreNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new ClaimValueRequirement(
                JoseClaimNames.Payload.Sub,
                usePayload: true,
                allowCollection: false,
                null!
            )
        );

        Assert.Equal("validValues", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheValidValuesAreEmpty_ThrowsArgumentException()
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            new ClaimValueRequirement(
                JoseClaimNames.Payload.Sub,
                usePayload: true,
                allowCollection: false,
                []
            )
        );

        Assert.Equal("validValues", exception.ParamName);
        Assert.StartsWith("No valid value is given.", exception.Message);
    }

    [Fact]
    public void Constructor_WhenAValidValueIsNull_ThrowsArgumentException()
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            new ClaimValueRequirement(
                JoseClaimNames.Payload.Sub,
                usePayload: true,
                allowCollection: false,
                ["24400320", null!]
            )
        );

        Assert.Equal("validValues", exception.ParamName);
        Assert.StartsWith("A valid value is null.", exception.Message);
    }

    [Fact]
    public void Constructor_WhenTheValidValuesEmptyAfterOneRead_KeepsTheValuesOfThatRead()
    {
        var validValues = new EmptiedAfterOneReadCollection("24400320");

        var requirement = new ClaimValueRequirement(
            JoseClaimNames.Payload.Sub,
            usePayload: true,
            allowCollection: false,
            validValues
        );

        Assert.True(
            requirement.ValidValues.SetEquals(["24400320"]),
            "The requirement checks one read of the values and keeps another."
        );
    }

    #endregion

    #region ValidValues Property Tests

    [Fact]
    public void ValidValues_WhenTheSourceChangesAfterConstruction_KeepsTheValuesGiven()
    {
        List<string> validValues = ["24400320"];
        var requirement = new ClaimValueRequirement(
            JoseClaimNames.Payload.Sub,
            usePayload: true,
            allowCollection: false,
            validValues
        );

        validValues.Add("90125");

        var holdsTheAddedValue = requirement.ValidValues.Contains("90125");

        Assert.False(holdsTheAddedValue, "The requirement shares the source collection.");
    }

    [Fact]
    public void ValidValues_WhenAValueDiffersOnlyInCase_DoesNotHoldIt()
    {
        var requirement = new ClaimValueRequirement(
            JoseClaimNames.Payload.Iss,
            usePayload: true,
            allowCollection: false,
            ["https://server.example.com"]
        );

        var holdsTheValue = requirement.ValidValues.Contains("https://SERVER.example.com");

        Assert.False(holdsTheValue, "The requirement compares its values ignoring case.");
    }

    #endregion
}
