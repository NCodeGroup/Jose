// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;

namespace NCode.Jose.Site.Reference;

public class ExperimentalApisTests
{
    /// <summary>
    /// The name of this class, which each fixture's name starts with.
    /// </summary>
    private const string Fixtures = nameof(ExperimentalApisTests);

    #region GetExperimentalApis Tests

    [Fact]
    public void GetExperimentalApis_WhenGivenFixtures_ListsTheMarkedTypesAndMembers()
    {
        var apis = ExperimentalApis.GetExperimentalApis([
            typeof(ExperimentalFixture),
            typeof(StableFixture),
        ]);

        Assert.Equal(
            [
                $"NCJEXP0001 F:{Fixtures}.StableFixture.Marked",
                $"NCJEXP0002 P:{Fixtures}.StableFixture.MarkedUse",
                $"NCJEXP0002 T:{Fixtures}.ExperimentalFixture",
            ],
            apis
        );
    }

    #endregion

    #region GetUnmarkedUses Tests

    [Fact]
    public void GetUnmarkedUses_WhenGivenFixtures_ListsTheUnmarkedMember()
    {
        var uses = ExperimentalApis.GetUnmarkedUses([
            typeof(ExperimentalFixture),
            typeof(StableFixture),
        ]);

        Assert.Equal(
            [
                $"{Fixtures}.StableFixture.UnmarkedUse names {Fixtures}.ExperimentalFixture",
            ],
            uses
        );
    }

    #endregion

    /// <summary>
    /// A type that carries the attribute itself, as an experimental package type does.
    /// </summary>
    [Experimental("NCJEXP0002")]
    private sealed class ExperimentalFixture
    {
        /// <summary>
        /// Gets a member, which the type's own attribute covers.
        /// </summary>
        public int Value { get; init; }
    }

    /// <summary>
    /// A type without the attribute, with members that carry it and members that don't.
    /// </summary>
    private sealed class StableFixture
    {
        /// <summary>
        /// A constant that carries the attribute.
        /// </summary>
        [Experimental("NCJEXP0001")]
        public const string Marked = "marked";

        /// <summary>
        /// A constant without the attribute, which names no experimental type.
        /// </summary>
        public const string Unmarked = "unmarked";

        /// <summary>
        /// Gets a member that names the experimental type and carries the attribute.
        /// </summary>
        [Experimental("NCJEXP0002")]
        public ExperimentalFixture? MarkedUse { get; init; }

        /// <summary>
        /// Gets a member that names the experimental type without the attribute.
        /// </summary>
        public IReadOnlyList<ExperimentalFixture> UnmarkedUse { get; init; } = [];
    }
}
