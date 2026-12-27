// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Jose.Algorithms;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Provides the <c>jwe-zip</c> target: the compressed payload of a JWE, encrypted by the harness with <c>dir</c> and
/// <c>A256GCM</c> under a header that names <c>DEF</c>, and decoded with the fuzz key, so the decompression and its
/// size limit read the input, which a mutated JWE never reaches past its authentication tag.
/// </summary>
// See ADR-1692 decision 3 and ADR-1725: a JOSE message that fails throws an exception derived from JoseException.
internal static class JweZipTarget
{
    /// <summary>
    /// The name of the target, which keys it in <see cref="FuzzTargets"/> and scopes the known findings it lets pass.
    /// </summary>
    public const string Name = "jwe-zip";

    /// <summary>
    /// The length of the authentication tag of <c>A256GCM</c>, in bytes.
    /// </summary>
    private const int TagSize = 16;

    /// <summary>
    /// Gets the base64url of the protected header, which names <c>dir</c>, <c>A256GCM</c> and <c>DEF</c>.
    /// </summary>
    private static string Header { get; } =
        BinaryTextEncoding.EncodeToString(
            """{"alg":"dir","enc":"A256GCM","zip":"DEF"}"""u8,
            BinaryTextFormat.Base64UrlStrict
        );

    /// <summary>
    /// Gets the fixed nonce of every input: the harness's inputs are its own, so a repeated nonce reveals nothing.
    /// </summary>
    private static byte[] Nonce { get; } = new byte[12];

    /// <summary>
    /// Encrypts the input as the compressed payload of a compact JWE, and decodes the JWE with the fuzz key.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Run(ReadOnlySpan<byte> input)
    {
        var token = Encrypt(input);
        var serializer = FuzzServices.Get<IJoseSerializer>();
        FuzzServices.Attempt(
            Name,
            () =>
            {
                var parsed = serializer.Parse(token);
                FuzzServices.Wait(ct => serializer.DecodeAsync(parsed, FuzzServices.Key, ct));
            },
            static exception => exception is JoseException
        );
    }

    /// <summary>
    /// Writes the seeds: the DEFLATE of a JSON payload, of a payload of 4096 repeated bytes, and of an empty payload.
    /// </summary>
    /// <param name="seeds">The writer of the target's seed corpus.</param>
    /// <param name="cancellationToken">A token that cancels the writing.</param>
    /// <returns>A task that is already complete.</returns>
    public static ValueTask WriteSeedsAsync(SeedWriter seeds, CancellationToken cancellationToken)
    {
        seeds.Write("json", Deflate("""{"iss":"https://issuer.example","sub":"alice"}"""u8));
        seeds.Write("repeated", Deflate(new byte[4096]));
        seeds.Write("empty", Deflate([]));
        return ValueTask.CompletedTask;
    }

    /// <summary>
    /// Encrypts a payload, as it is, into a compact JWE under the header that names <c>DEF</c>.
    /// </summary>
    /// <param name="payload">The payload, which the recipient inflates.</param>
    /// <returns>The compact JWE.</returns>
    private static string Encrypt(ReadOnlySpan<byte> payload)
    {
        var associatedData = SecureEncoding.ASCII.GetBytes(Header);
        var cipherText = new byte[payload.Length];
        var tag = new byte[TagSize];
        using var aesGcm = new AesGcm(FuzzServices.KeyBytes, TagSize);
        aesGcm.Encrypt(Nonce, payload, cipherText, tag, associatedData);

        var nonce = BinaryTextEncoding.EncodeToString(Nonce, BinaryTextFormat.Base64UrlStrict);
        var body = BinaryTextEncoding.EncodeToString(cipherText, BinaryTextFormat.Base64UrlStrict);
        var mac = BinaryTextEncoding.EncodeToString(tag, BinaryTextFormat.Base64UrlStrict);
        return $"{Header}..{nonce}.{body}.{mac}";
    }

    /// <summary>
    /// Compresses bytes with the registered <c>DEF</c> algorithm.
    /// </summary>
    /// <param name="data">The bytes to compress.</param>
    /// <returns>The compressed bytes.</returns>
    /// <exception cref="InvalidOperationException"><c>DEF</c> is not registered.</exception>
    private static byte[] Deflate(ReadOnlySpan<byte> data)
    {
        var algorithms = FuzzServices.Get<IAlgorithmCollectionProvider>().Collection;
        if (
            !algorithms.TryGetCompressionAlgorithm(
                AlgorithmNames.Compression.Deflate,
                out var deflate
            )
        )
            throw new InvalidOperationException("DEF is not registered.");

        var output = BufferFactory.CreateArrayBufferWriter();
        deflate.Compress(data, output);
        return output.WrittenSpan.ToArray();
    }
}
