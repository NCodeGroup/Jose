// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Jose.Tests;

/// <summary>
/// A theory that runs only where the platform supports ML-DSA and is reported as skipped elsewhere.
/// </summary>
public sealed class MlDsaTheoryAttribute : TheoryAttribute
{
    /// <summary>
    /// Initializes a new instance of the <see cref="MlDsaTheoryAttribute"/> class.
    /// </summary>
    public MlDsaTheoryAttribute()
    {
        if (!MLDsa.IsSupported)
        {
            Skip = "The test needs a platform cryptography library that supports ML-DSA.";
        }
    }
}
