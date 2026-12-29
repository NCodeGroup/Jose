// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Cose.Tests;

/// <summary>
/// A fact that runs only where the platform supports AES-CCM and is reported as skipped elsewhere.
/// </summary>
public sealed class AesCcmFactAttribute : FactAttribute
{
    /// <summary>
    /// Initializes a new instance of the <see cref="AesCcmFactAttribute"/> class.
    /// </summary>
    public AesCcmFactAttribute()
    {
        if (!AesCcm.IsSupported)
        {
            Skip = "The test needs a platform cryptography library that supports AES-CCM.";
        }
    }
}
