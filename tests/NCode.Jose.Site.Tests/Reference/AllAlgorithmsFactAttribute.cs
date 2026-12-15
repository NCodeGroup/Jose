// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Jose.Site.Reference;

/// <summary>
/// A fact that runs only where the platform's cryptography supports every algorithm a
/// package registers only where it is available, ML-DSA and ECDSA over secp256k1, and is
/// reported as skipped elsewhere: the algorithms page lists them all, so only such a
/// platform registers every algorithm it names.
/// </summary>
public sealed class AllAlgorithmsFactAttribute : FactAttribute
{
    /// <summary>
    /// Initializes a new instance of the <see cref="AllAlgorithmsFactAttribute"/> class.
    /// </summary>
    public AllAlgorithmsFactAttribute()
    {
        if (!MLDsa.IsSupported)
        {
            Skip = "The platform's cryptography does not support ML-DSA.";
        }
        else if (!IsSecp256k1Supported())
        {
            Skip = "The platform's cryptography does not support secp256k1.";
        }
    }

    /// <summary>
    /// Creates a secp256k1 key and signs and verifies with it, as the probe that
    /// <c>AddSecp256k1()</c> runs before it registers <c>ES256K</c> does (ADR-1392).
    /// </summary>
    /// <returns><c>true</c> when the platform's ECDSA supports secp256k1; otherwise,
    /// <c>false</c>.</returns>
    private static bool IsSecp256k1Supported()
    {
        try
        {
            using var key = ECDsa.Create(ECCurve.CreateFromValue("1.3.132.0.10"));
            byte[] data = [0x01];
            var signature = key.SignData(data, HashAlgorithmName.SHA256);
            return key.VerifyData(data, signature, HashAlgorithmName.SHA256);
        }
        catch (Exception exception)
            when (exception is CryptographicException or PlatformNotSupportedException)
        {
            return false;
        }
    }
}
