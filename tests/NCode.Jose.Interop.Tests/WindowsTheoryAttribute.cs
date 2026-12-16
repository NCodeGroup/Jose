// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Xunit;

namespace NCode.Jose.Interop.Tests;

/// <summary>
/// A theory that runs only on Windows and is reported as skipped on every other platform.
/// </summary>
public sealed class WindowsTheoryAttribute : TheoryAttribute
{
    /// <summary>
    /// Initializes a new instance of the <see cref="WindowsTheoryAttribute"/> class.
    /// </summary>
    public WindowsTheoryAttribute()
    {
        if (!OperatingSystem.IsWindows())
        {
            Skip = "The test asserts a behavior of Microsoft.IdentityModel on Windows.";
        }
    }
}
