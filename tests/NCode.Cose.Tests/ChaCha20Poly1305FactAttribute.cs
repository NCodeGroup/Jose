// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Cose.Tests;

/// <summary>
/// A fact that runs only where the platform supports ChaCha20/Poly1305 and is reported as skipped elsewhere.
/// </summary>
public sealed class ChaCha20Poly1305FactAttribute : FactAttribute
{
    /// <summary>
    /// Initializes a new instance of the <see cref="ChaCha20Poly1305FactAttribute"/> class.
    /// </summary>
    public ChaCha20Poly1305FactAttribute()
    {
        if (!ChaCha20Poly1305.IsSupported)
        {
            Skip =
                "The test needs a platform cryptography library that supports ChaCha20/Poly1305.";
        }
    }
}
