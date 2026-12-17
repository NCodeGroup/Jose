// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Benchmarks;

/// <summary>
/// Holds the values that more than one benchmark class signs, encrypts or issues with, or makes its keys with.
/// </summary>
internal static class BenchmarkInputs
{
    /// <summary>
    /// The claims that the JWS, JWE and <c>COSE_Sign1</c> benchmarks sign or encrypt.
    /// </summary>
    public const string Payload = """{"sub":"alice","scope":"read write"}""";

    /// <summary>
    /// The issuer that a JWT or an SD-JWT names and its validation requires.
    /// </summary>
    public const string Issuer = "https://issuer.example";

    /// <summary>
    /// The name of the ECDSA signature algorithm.
    /// </summary>
    public const string Es256 = "ES256";

    /// <summary>
    /// The key ID of an RSA key.
    /// </summary>
    public const string RsaKeyId = "rsa-1";

    /// <summary>
    /// The key ID of an EC key.
    /// </summary>
    public const string EcKeyId = "ec-1";

    /// <summary>
    /// The key ID of an OKP key.
    /// </summary>
    public const string OkpKeyId = "okp-1";

    /// <summary>
    /// The key ID of an ML-DSA key.
    /// </summary>
    public const string MlDsaKeyId = "ml-dsa-1";

    /// <summary>
    /// The size of an RSA key, in bits.
    /// </summary>
    public const int RsaKeySizeBits = 2048;

    /// <summary>
    /// The size of a symmetric key, in bytes.
    /// </summary>
    public const int SymmetricKeySizeBytes = 32;

    /// <summary>
    /// The seed of the random bytes of a symmetric key, so every run makes the same key.
    /// </summary>
    public const int SymmetricKeySeed = 8032;

    /// <summary>
    /// Gets how long a JWT and a key binding stay valid, longer than a benchmark process runs.
    /// </summary>
    public static TimeSpan TokenLifetime { get; } = TimeSpan.FromHours(1);
}
