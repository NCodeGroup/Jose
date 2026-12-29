// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Cose.Tests;

/// <summary>
/// A theory that runs only where the platform supports AES-CCM and is reported as skipped elsewhere.
/// </summary>
public sealed class AesCcmTheoryAttribute : TheoryAttribute
{
    /// <summary>
    /// Initializes a new instance of the <see cref="AesCcmTheoryAttribute"/> class.
    /// </summary>
    public AesCcmTheoryAttribute()
    {
        if (!AesCcm.IsSupported)
        {
            Skip = "The test needs a platform cryptography library that supports AES-CCM.";
        }
    }
}
