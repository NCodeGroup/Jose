// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections;
using NCode.Jose;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

public sealed class TokenTypeRequirementTests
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
    public void Constructor_WhenTheTokenTypesAreNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() => new TokenTypeRequirement(null!));

        Assert.Equal("validTokenTypes", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheTokenTypesAreEmpty_ThrowsArgumentException()
    {
        var exception = Assert.Throws<ArgumentException>(() => new TokenTypeRequirement([]));

        Assert.Equal("validTokenTypes", exception.ParamName);
        Assert.StartsWith("No token type is given.", exception.Message);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Constructor_WhenATokenTypeIsNullOrEmpty_ThrowsArgumentException(string? tokenType)
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            new TokenTypeRequirement([JoseTokenTypes.Jwt, tokenType!])
        );

        Assert.Equal("validTokenTypes", exception.ParamName);
        Assert.StartsWith("A token type is null or empty.", exception.Message);
    }

    [Fact]
    public void Constructor_WhenTheTokenTypesEmptyAfterOneRead_KeepsTheTypesOfThatRead()
    {
        var tokenTypes = new EmptiedAfterOneReadCollection(JoseTokenTypes.AccessTokenJwt);

        var requirement = new TokenTypeRequirement(tokenTypes);

        Assert.True(
            requirement.ValidTokenTypes.SetEquals([JoseTokenTypes.AccessTokenJwt]),
            "The requirement checks one read of the token types and keeps another."
        );
    }

    #endregion

    #region ValidTokenTypes Property Tests

    [Fact]
    public void ValidTokenTypes_WhenTheSourceChangesAfterConstruction_KeepsTheTypesGiven()
    {
        List<string> tokenTypes = [JoseTokenTypes.AccessTokenJwt];
        var requirement = new TokenTypeRequirement(tokenTypes);

        tokenTypes.Add(JoseTokenTypes.Jwt);

        var holdsTheAddedType = requirement.ValidTokenTypes.Contains(JoseTokenTypes.Jwt);

        Assert.False(holdsTheAddedType, "The requirement shares the source collection.");
    }

    [Theory]
    [InlineData("at+jwt")]
    [InlineData("AT+JWT")]
    [InlineData("application/at+jwt")]
    [InlineData("Application/AT+JWT")]
    public void ValidTokenTypes_WhenATypeIsTheSameMediaType_ContainsIt(string tokenType)
    {
        var requirement = new TokenTypeRequirement([JoseTokenTypes.AccessTokenJwt]);

        var containsTheType = requirement.ValidTokenTypes.Contains(tokenType);

        Assert.True(
            containsTheType,
            "The requirement compares its types other than as media types."
        );
    }

    [Theory]
    [InlineData("jwt")]
    [InlineData("text/at+jwt")]
    [InlineData("application/application/at+jwt")]
    public void ValidTokenTypes_WhenATypeIsAnotherMediaType_DoesNotContainIt(string tokenType)
    {
        var requirement = new TokenTypeRequirement([JoseTokenTypes.AccessTokenJwt]);

        var containsTheType = requirement.ValidTokenTypes.Contains(tokenType);

        Assert.False(containsTheType, "The requirement matches another media type.");
    }

    [Theory]
    [InlineData("at+jwt")]
    [InlineData("AT+JWT")]
    [InlineData("application/at+jwt")]
    [InlineData("Application/AT+JWT")]
    public void ValidTokenTypes_WhenManyTypesAreGiven_ContainsTheSameMediaTypeOfOne(
        string tokenType
    )
    {
        string[] tokenTypes =
        [
            "a+jwt",
            "b+jwt",
            "c+jwt",
            "d+jwt",
            "e+jwt",
            "f+jwt",
            "g+jwt",
            "h+jwt",
            "i+jwt",
            JoseTokenTypes.AccessTokenJwt,
        ];
        var requirement = new TokenTypeRequirement(tokenTypes);

        var containsTheType = requirement.ValidTokenTypes.Contains(tokenType);

        Assert.True(
            containsTheType,
            "The requirement compares its types other than as media types."
        );
    }

    [Fact]
    public void ValidTokenTypes_WhenConstructed_KeepsEachTypeAsGiven()
    {
        var requirement = new TokenTypeRequirement([JoseTokenTypes.AccessTokenJwt]);

        Assert.Equal([JoseTokenTypes.AccessTokenJwt], requirement.ValidTokenTypes);
    }

    #endregion
}
