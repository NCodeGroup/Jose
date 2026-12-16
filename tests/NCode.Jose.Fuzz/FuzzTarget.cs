// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using SharpFuzz;

namespace NCode.Jose.Fuzz;

/// <summary>
/// A fuzz target: the action libFuzzer runs on each input, and the writer of the target's seed corpus.
/// </summary>
/// <param name="Run">The action libFuzzer runs on each input.</param>
/// <param name="WriteSeedsAsync">The writer of the target's seed corpus.</param>
// See ADR-1692 decision 2.
internal sealed record FuzzTarget(
    ReadOnlySpanAction Run,
    Func<SeedWriter, CancellationToken, ValueTask> WriteSeedsAsync
);
