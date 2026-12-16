// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Benchmarks;

// BenchmarkDotNet calls a setup or benchmark method with no argument and awaits the Task or ValueTask it returns.
#pragma warning disable NCJ0002, NCJ0003

/// <summary>
/// Measures an <c>ES256</c> <c>COSE_Sign1</c> signing and its verification.
/// </summary>
[MemoryDiagnoser]
public class CoseBenchmarks
{
    /// <summary>
    /// Gets the content that the message signs.
    /// </summary>
    private static byte[] Content { get; } = SecureEncoding.UTF8.GetBytes(BenchmarkInputs.Payload);

    /// <summary>
    /// Initializes a new instance of the <see cref="CoseBenchmarks"/> class.
    /// </summary>
    public CoseBenchmarks()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddCoseLibrary();
        var provider = services.BuildServiceProvider();

        Serializer = provider.GetRequiredService<ICoseSerializer>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var metadata = new KeyMetadata { KeyId = BenchmarkInputs.EcKeyId };
        Credentials = new CoseCredentials(
            keyFactory.CreateEcc(metadata, ecdsa),
            CoseAlgorithms.Es256
        );
        VerificationParameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            Keys = [keyFactory.CreateEccPublicKey(metadata, ecdsa)],
        };
    }

    /// <summary>
    /// Gets the serializer that signs and verifies the message.
    /// </summary>
    private ICoseSerializer Serializer { get; }

    /// <summary>
    /// Gets the credentials that sign the message.
    /// </summary>
    private CoseCredentials Credentials { get; }

    /// <summary>
    /// Gets the parameters that the verification uses.
    /// </summary>
    private CoseVerificationParameters VerificationParameters { get; }

    /// <summary>
    /// Gets the parameters that the signing uses.
    /// </summary>
    private CoseEncodingParameters EncodingParameters { get; } = new();

    /// <summary>
    /// Gets or sets the signed message that <see cref="Verify"/> verifies.
    /// </summary>
    private byte[] Message { get; set; } = [];

    /// <summary>
    /// Signs the message that <see cref="Verify"/> verifies.
    /// </summary>
    /// <returns>A task that completes when the message is signed.</returns>
    [GlobalSetup]
    public async Task SetupAsync()
    {
        Message = await Serializer.EncodeSign1Async(
            Content,
            Credentials,
            EncodingParameters,
            CancellationToken.None
        );
    }

    /// <summary>
    /// Signs the content as a <c>COSE_Sign1</c> message.
    /// </summary>
    /// <returns>A task whose result is the encoded message.</returns>
    [Benchmark]
    public ValueTask<byte[]> Sign() =>
        Serializer.EncodeSign1Async(
            Content,
            Credentials,
            EncodingParameters,
            CancellationToken.None
        );

    /// <summary>
    /// Verifies the signed message.
    /// </summary>
    /// <returns>The verified message.</returns>
    [Benchmark]
    public CoseVerifiedMessage Verify() => Serializer.Verify(Message, VerificationParameters);
}
#pragma warning restore NCJ0002, NCJ0003
