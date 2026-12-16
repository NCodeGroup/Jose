// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using NCode.Buffers;
using NCode.Jose.EdDsa.Keys;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.Benchmarks;

/// <summary>
/// Generates the OKP keys of the benchmarks, which <see cref="ISecretKeyFactory"/> has no method for.
/// </summary>
internal static class OkpKeys
{
    /// <summary>
    /// Generates an <c>Ed25519</c> key through the OKP key type that <c>AddEdDsa()</c> registers.
    /// </summary>
    /// <param name="keyTypes">The catalog that holds the OKP key type.</param>
    /// <param name="metadata">The metadata of the key.</param>
    /// <returns>The key, which holds its private key and its public key.</returns>
    public static SecretKey GenerateEd25519(ISecretKeyTypeCatalog keyTypes, KeyMetadata metadata)
    {
        if (!keyTypes.TryGet(OkpSecretKey.TypeName, out var descriptor))
            throw new InvalidOperationException("The OKP key type is not registered.");

        using var keyMaterial = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
        IBufferWriter<byte> writer = keyMaterial;
        var parameters = new SecretKeyGenerationParameters { KeySizeBits = 256, Curve = "Ed25519" };
        using var generated = descriptor.GenerateKeyMaterial(parameters, ref writer);
        return descriptor.DeserializeKeyMaterial(
            metadata,
            generated.SecretEncoding,
            keyMaterial.WrittenSpan
        );
    }
}
