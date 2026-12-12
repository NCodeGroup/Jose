// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Xunit;

namespace NCode.Jwk.Tests;

/// <summary>
/// A theory that runs only where the platform supports SHA3-256, SHA3-384 and SHA3-512, which some Windows versions
/// lack, and is reported as skipped elsewhere.
/// </summary>
public sealed class Sha3TheoryAttribute : TheoryAttribute
{
    /// <summary>
    /// Initializes a new instance of the <see cref="Sha3TheoryAttribute"/> class.
    /// </summary>
    public Sha3TheoryAttribute()
    {
        if (!SHA3_256.IsSupported || !SHA3_384.IsSupported || !SHA3_512.IsSupported)
        {
            Skip = "The test needs a platform cryptography library that supports SHA-3.";
        }
    }
}
