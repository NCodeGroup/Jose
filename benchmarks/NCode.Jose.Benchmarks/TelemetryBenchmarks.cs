// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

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
/// Measures the public JOSE operations with no telemetry listener: an <c>HS256</c> JWS signing and its verification,
/// and a <c>dir</c> and <c>A256GCM</c> JWE encryption and its decryption.
/// </summary>
[MemoryDiagnoser]
public class TelemetryBenchmarks
{
    /// <summary>
    /// The claims that each benchmark signs or encrypts.
    /// </summary>
    private const string Payload = """{"sub":"alice","scope":"read write"}""";

    /// <summary>
    /// Initializes a new instance of the <see cref="TelemetryBenchmarks"/> class.
    /// </summary>
    public TelemetryBenchmarks()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary();
        var provider = services.BuildServiceProvider();

        Serializer = provider.GetRequiredService<IJoseSerializer>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        if (
            !algorithms.TryGetSignatureAlgorithm("HS256", out var hs256)
            || !algorithms.TryGetKeyManagementAlgorithm("dir", out var direct)
            || !algorithms.TryGetAuthenticatedEncryptionAlgorithm("A256GCM", out var a256Gcm)
        )
            throw new InvalidOperationException("HS256, dir or A256GCM is not registered.");

        var random = new Random(8032);
        var keyBytes = new byte[32];
        random.NextBytes(keyBytes);
        HmacKey = keyFactory.CreateSymmetric(new KeyMetadata { KeyId = "hmac-1" }, keyBytes);
        random.NextBytes(keyBytes);
        ContentKey = keyFactory.CreateSymmetric(new KeyMetadata { KeyId = "dir-1" }, keyBytes);

        SigningEncoder = Serializer.CreateEncoder(
            new JoseSigningOptions(new JoseSigningCredentials(HmacKey, hs256))
        );
        EncryptionEncoder = Serializer.CreateEncoder(
            new JoseEncryptionOptions(new JoseEncryptionCredentials(ContentKey, direct, a256Gcm))
        );
    }

    /// <summary>
    /// Gets the serializer that verifies and decrypts the tokens.
    /// </summary>
    private IJoseSerializer Serializer { get; }

    /// <summary>
    /// Gets the key that signs and verifies the <c>HS256</c> JWS.
    /// </summary>
    private SecretKey HmacKey { get; }

    /// <summary>
    /// Gets the key that encrypts and decrypts the <c>dir</c> JWE.
    /// </summary>
    private SecretKey ContentKey { get; }

    /// <summary>
    /// Gets the encoder that signs the payload as an <c>HS256</c> JWS.
    /// </summary>
    private JoseEncoder SigningEncoder { get; }

    /// <summary>
    /// Gets the encoder that encrypts the payload as a <c>dir</c> and <c>A256GCM</c> JWE.
    /// </summary>
    private JoseEncoder EncryptionEncoder { get; }

    /// <summary>
    /// Gets or sets the JWS that <see cref="VerifyHs256"/> verifies.
    /// </summary>
    private string Jws { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the JWE that <see cref="DecryptDirA256Gcm"/> decrypts.
    /// </summary>
    private string Jwe { get; set; } = string.Empty;

    /// <summary>
    /// Makes the JWS and the JWE to verify and decrypt.
    /// </summary>
    /// <returns>A task that completes when both tokens are made.</returns>
    [GlobalSetup]
    public async Task SetupAsync()
    {
        Jws = await SigningEncoder.EncodeAsync(Payload, CancellationToken.None);
        Jwe = await EncryptionEncoder.EncodeAsync(Payload, CancellationToken.None);
    }

    /// <summary>
    /// Signs the payload as an <c>HS256</c> JWS.
    /// </summary>
    /// <returns>A task whose result is the compact JWS.</returns>
    [Benchmark]
    public ValueTask<string> SignHs256() =>
        SigningEncoder.EncodeAsync(Payload, CancellationToken.None);

    /// <summary>
    /// Verifies the <c>HS256</c> JWS and decodes its payload.
    /// </summary>
    /// <returns>A task whose result is the decoded payload.</returns>
    [Benchmark]
    public ValueTask<string> VerifyHs256() =>
        Serializer.DecodeAsync(Jws, HmacKey, CancellationToken.None);

    /// <summary>
    /// Encrypts the payload as a <c>dir</c> and <c>A256GCM</c> JWE.
    /// </summary>
    /// <returns>A task whose result is the compact JWE.</returns>
    [Benchmark]
    public ValueTask<string> EncryptDirA256Gcm() =>
        EncryptionEncoder.EncodeAsync(Payload, CancellationToken.None);

    /// <summary>
    /// Decrypts the <c>dir</c> and <c>A256GCM</c> JWE and decodes its payload.
    /// </summary>
    /// <returns>A task whose result is the decoded payload.</returns>
    [Benchmark]
    public ValueTask<string> DecryptDirA256Gcm() =>
        Serializer.DecodeAsync(Jwe, ContentKey, CancellationToken.None);
}
#pragma warning restore NCJ0002, NCJ0003
