// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Fuzz;

/// <summary>
/// Recognizes the exceptions of the findings that issues of their own track, each in the targets whose runs showed it.
/// Only those targets let a finding pass, so a scheduled run stays green while it looks for new findings, the same
/// exception in another target still fails its run, and the fix of each finding deletes its member here. The harness
/// names no finding, so <see cref="Matches"/> returns <see langword="false"/> and keeps its shape for the next one.
/// </summary>
// See ADR-1692 decision 3.
internal static class KnownFindings
{
    /// <summary>
    /// Gets whether the exception is a known finding of the target. The harness names no finding, so no exception is
    /// one.
    /// </summary>
    /// <param name="target">The name of the target whose read threw the exception.</param>
    /// <param name="exception">The exception the target's read threw.</param>
    /// <returns><see langword="true"/> for a known finding of the target; otherwise, <see langword="false"/>.</returns>
    public static bool Matches(string target, Exception exception) => false;
}
