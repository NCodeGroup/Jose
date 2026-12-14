// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Jose.Tests;

/// <summary>
/// A fact that runs only where the platform's cryptography supports a post-quantum algorithm, or, when
/// <c>requiresSupport</c> is <c>false</c>, only where it lacks that algorithm. It is reported as skipped elsewhere.
/// </summary>
public sealed class PlatformFactAttribute : FactAttribute
{
    /// <summary>
    /// The size of the message representative that ML-DSA signs when a caller supplies it, in bytes.
    /// </summary>
    private const int MessageRepresentativeSizeBytes = 64;

    /// <summary>
    /// Initializes a new instance of the <see cref="PlatformFactAttribute"/> class.
    /// </summary>
    /// <param name="algorithm">The algorithm: <c>ML-DSA</c>, <c>ML-DSA-MU</c> (ML-DSA that signs a message
    /// representative), <c>ML-KEM</c> or <c>SLH-DSA</c>.</param>
    /// <param name="requiresSupport"><c>true</c> to run the test only where the platform supports the algorithm;
    /// <c>false</c> to run it only where it does not.</param>
    public PlatformFactAttribute(string algorithm, bool requiresSupport = true)
    {
        if (IsSupported(algorithm) == requiresSupport)
        {
            return;
        }

        Skip = requiresSupport
            ? $"The test needs a platform cryptography library that supports {algorithm}."
            : $"The test needs a platform cryptography library that lacks {algorithm}.";
    }

    // .NET's SlhDsa type and ML-DSA's external-μ signing are [Experimental] (SYSLIB5006), but FIPS 204 and FIPS 205
    // fix the algorithms.
#pragma warning disable SYSLIB5006
    /// <summary>
    /// Gets whether the platform's cryptography supports an algorithm.
    /// </summary>
    /// <param name="algorithm">The algorithm: <c>ML-DSA</c>, <c>ML-DSA-MU</c>, <c>ML-KEM</c> or <c>SLH-DSA</c>.</param>
    private static bool IsSupported(string algorithm) =>
        algorithm switch
        {
            "ML-DSA" => MLDsa.IsSupported,
            "ML-DSA-MU" => IsMessageRepresentativeSigningSupported(),
            "ML-KEM" => MLKem.IsSupported,
            "SLH-DSA" => SlhDsa.IsSupported,
            _ => throw new ArgumentOutOfRangeException(
                nameof(algorithm),
                algorithm,
                "The algorithm is not ML-DSA, ML-DSA-MU, ML-KEM or SLH-DSA."
            ),
        };

    /// <summary>
    /// Gets whether the platform's ML-DSA signs a message representative. A platform that supports ML-DSA can still
    /// lack it, as Windows does.
    /// </summary>
    private static bool IsMessageRepresentativeSigningSupported()
    {
        if (!MLDsa.IsSupported)
        {
            return false;
        }

        using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        try
        {
            key.SignMu(new byte[MessageRepresentativeSizeBytes]);
            return true;
        }
        catch (PlatformNotSupportedException)
        {
            return false;
        }
    }
#pragma warning restore SYSLIB5006
}
