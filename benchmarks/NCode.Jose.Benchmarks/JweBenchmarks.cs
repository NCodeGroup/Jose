// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Benchmarks;

// BenchmarkDotNet calls a setup or benchmark method with no argument and awaits the Task or ValueTask it returns.
#pragma warning disable NCJ0002, NCJ0003

/// <summary>
/// Measures a compact JWE encryption and its decryption with <c>A256GCM</c> content encryption for one key management
/// algorithm of each encryption family: <c>RSA-OAEP-256</c> and <c>A256GCMKW</c>.
/// </summary>
[MemoryDiagnoser]
public class JweBenchmarks
{
    /// <summary>
    /// The claims that each benchmark encrypts.
    /// </summary>
    private const string Payload = """{"sub":"alice","scope":"read write"}""";

    /// <summary>
    /// The name of the RSA key management algorithm.
    /// </summary>
    private const string RsaOaep256 = "RSA-OAEP-256";

    /// <summary>
    /// The name of the AES-GCM key management algorithm.
    /// </summary>
    private const string A256GcmKw = "A256GCMKW";

    /// <summary>
    /// The name of the content encryption algorithm.
    /// </summary>
    private const string A256Gcm = "A256GCM";

    /// <summary>
    /// Gets the names of the key management algorithms to measure.
    /// </summary>
    public static IEnumerable<string> AlgorithmNames { get; } = [RsaOaep256, A256GcmKw];

    /// <summary>
    /// Initializes a new instance of the <see cref="JweBenchmarks"/> class.
    /// </summary>
    public JweBenchmarks()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary();
        var provider = services.BuildServiceProvider();

        Serializer = provider.GetRequiredService<IJoseSerializer>();
        KeyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        Algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        (Encoder, DecryptionKey) = CreateEncryption(A256GcmKw);
    }

    /// <summary>
    /// Gets or sets the name of the key management algorithm that encrypts and decrypts the JWE.
    /// </summary>
    [ParamsSource(nameof(AlgorithmNames))]
    public string Algorithm { get; set; } = A256GcmKw;

    /// <summary>
    /// Gets the serializer that decrypts the JWE.
    /// </summary>
    private IJoseSerializer Serializer { get; }

    /// <summary>
    /// Gets the factory that makes the keys.
    /// </summary>
    private ISecretKeyFactory KeyFactory { get; }

    /// <summary>
    /// Gets the algorithms that encrypt the JWE.
    /// </summary>
    private IAlgorithmCollection Algorithms { get; }

    /// <summary>
    /// Gets or sets the encoder that encrypts the payload with <see cref="Algorithm"/>.
    /// </summary>
    private JoseEncoder Encoder { get; set; }

    /// <summary>
    /// Gets or sets the key that a recipient holds for <see cref="Algorithm"/>.
    /// </summary>
    private SecretKey DecryptionKey { get; set; }

    /// <summary>
    /// Gets or sets the JWE that <see cref="Decrypt"/> decrypts.
    /// </summary>
    private string Jwe { get; set; } = string.Empty;

    /// <summary>
    /// Makes the encoder, the decryption key and the JWE for <see cref="Algorithm"/>.
    /// </summary>
    /// <returns>A task that completes when the JWE is made.</returns>
    [GlobalSetup]
    public async Task SetupAsync()
    {
        (Encoder, DecryptionKey) = CreateEncryption(Algorithm);
        Jwe = await Encoder.EncodeAsync(Payload, CancellationToken.None);
    }

    /// <summary>
    /// Encrypts the payload as a compact JWE.
    /// </summary>
    /// <returns>A task whose result is the compact JWE.</returns>
    [Benchmark]
    public ValueTask<string> Encrypt() => Encoder.EncodeAsync(Payload, CancellationToken.None);

    /// <summary>
    /// Decrypts the JWE and decodes its payload.
    /// </summary>
    /// <returns>A task whose result is the decoded payload.</returns>
    [Benchmark]
    public ValueTask<string> Decrypt() =>
        Serializer.DecodeAsync(Jwe, DecryptionKey, CancellationToken.None);

    /// <summary>
    /// Makes the encoder and the decryption key of a key management algorithm.
    /// </summary>
    /// <param name="algorithmName">The name of the key management algorithm.</param>
    /// <returns>The encoder that encrypts with the algorithm, and the key that decrypts what it encrypts.</returns>
    private (JoseEncoder Encoder, SecretKey DecryptionKey) CreateEncryption(string algorithmName)
    {
        if (
            !Algorithms.TryGetKeyManagementAlgorithm(algorithmName, out var algorithm)
            || !Algorithms.TryGetAuthenticatedEncryptionAlgorithm(A256Gcm, out var a256Gcm)
        )
            throw new InvalidOperationException($"{algorithmName} or {A256Gcm} is not registered.");

        var (encryptionKey, decryptionKey) = algorithmName switch
        {
            RsaOaep256 => CreateRsaKeys(),
            A256GcmKw => CreateAesKeys(),
            _ => throw new InvalidOperationException($"No key is made for {algorithmName}."),
        };
        var credentials = new JoseEncryptionCredentials(encryptionKey, algorithm, a256Gcm);
        var encoder = Serializer.CreateEncoder(new JoseEncryptionParameters(credentials));
        return (encoder, decryptionKey);
    }

    /// <summary>
    /// Makes the keys of <c>RSA-OAEP-256</c>.
    /// </summary>
    /// <returns>The public key that encrypts and the private key that decrypts.</returns>
    private (SecretKey Encryption, SecretKey Decryption) CreateRsaKeys()
    {
        using var rsa = RSA.Create(2048);
        var metadata = new KeyMetadata { KeyId = "rsa-1" };
        return (KeyFactory.CreateRsaPublicKey(metadata, rsa), KeyFactory.CreateRsa(metadata, rsa));
    }

    /// <summary>
    /// Makes the key of <c>A256GCMKW</c>, which encrypts and decrypts.
    /// </summary>
    /// <returns>The encryption key and the decryption key, which are the same key.</returns>
    private (SecretKey Encryption, SecretKey Decryption) CreateAesKeys()
    {
        var keyBytes = new byte[32];
        new Random(8032).NextBytes(keyBytes);
        var key = KeyFactory.CreateSymmetric(new KeyMetadata { KeyId = "aes-1" }, keyBytes);
        return (key, key);
    }
}
#pragma warning restore NCJ0002, NCJ0003
