// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using BenchmarkDotNet.Running;

namespace NCode.Jose.Benchmarks;

/// <summary>
/// Runs the benchmarks that the command line selects.
/// </summary>
internal static class Program
{
    /// <summary>
    /// Runs the benchmarks that the arguments select.
    /// </summary>
    /// <param name="args">The BenchmarkDotNet arguments, such as <c>--filter</c>.</param>
    /// <returns><c>0</c> when every benchmark ran and passed its validation; otherwise, <c>1</c>.</returns>
    private static int Main(string[] args)
    {
        var summaries = BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(args);

        var failed = summaries.Any(summary =>
            summary.HasCriticalValidationErrors || summary.Reports.Any(report => !report.Success)
        );

        return failed ? 1 : 0;
    }
}
