// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using SharpFuzz;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Runs a target on saved inputs without libFuzzer, such as its seed corpus or an input that a fuzz run saved.
/// </summary>
// See ADR-1692.
internal static class Replay
{
    /// <summary>
    /// Runs the target on the file, or on each file of the folder in ordinal order, and prints each input whose run
    /// throws, with the exception.
    /// </summary>
    /// <param name="target">The target to run.</param>
    /// <param name="path">A file, or a folder of files, each one input.</param>
    /// <returns><c>0</c> when every input ran without an exception; <c>1</c> when one threw; <c>2</c> when the path
    /// names no file or folder.</returns>
    public static int Run(ReadOnlySpanAction target, string path)
    {
        string[] files;
        if (Directory.Exists(path))
            files = [.. Directory.GetFiles(path).Order(StringComparer.Ordinal)];
        else if (File.Exists(path))
            files = [path];
        else
        {
            Console.Error.WriteLine($"No file or folder: {path}");
            return 2;
        }

        var failed = 0;
        foreach (var file in files)
        {
            var input = File.ReadAllBytes(file);
            try
            {
                target(input);
            }
            catch (Exception exception)
            {
                ++failed;
                Console.Error.WriteLine($"{file}: {exception}");
            }
        }

        Console.WriteLine($"Replayed {files.Length} inputs: {failed} failed.");
        return failed == 0 ? 0 : 1;
    }
}
