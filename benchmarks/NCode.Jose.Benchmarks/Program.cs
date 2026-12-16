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
    /// The BenchmarkDotNet option that selects the benchmarks to run.
    /// </summary>
    private const string FilterOption = "--filter";

    /// <summary>
    /// Runs the benchmarks that the arguments select, or every benchmark when they name no filter.
    /// </summary>
    /// <param name="args">The BenchmarkDotNet arguments, such as <c>--filter</c> or <c>--job</c>.</param>
    /// <returns><c>0</c> when every benchmark ran and passed its validation; otherwise, <c>1</c>.</returns>
    private static int Main(string[] args)
    {
        string[] arguments = HasFilter(args) ? args : [.. args, FilterOption, "*"];
        var summaries = BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(arguments);

        var failed = summaries.Any(summary =>
            summary.HasCriticalValidationErrors || summary.Reports.Any(report => !report.Success)
        );

        return failed ? 1 : 0;
    }

    /// <summary>
    /// Determines whether the arguments name a filter, with <c>--filter</c>, <c>--filter=</c> or <c>-f</c>.
    /// </summary>
    /// <param name="args">The BenchmarkDotNet arguments.</param>
    /// <returns><see langword="true"/> when an argument names a filter; otherwise, <see langword="false"/>.</returns>
    private static bool HasFilter(string[] args) =>
        Array.Exists(args, argument =>
            argument is FilterOption or "-f"
            || argument.StartsWith(FilterOption + "=", StringComparison.Ordinal)
        );
}
