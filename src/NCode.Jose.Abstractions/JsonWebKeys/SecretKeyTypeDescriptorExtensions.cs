// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.JsonWebKeys;

/// <summary>
/// Imports a public key through an <see cref="ISecretKeyTypeDescriptor"/>: a copy of NCode.Secrets'
/// <c>SecretKeyTypeDescriptorExtensions</c>, which the package <c>NCode.Secrets.Abstractions</c> doesn't hold.
/// </summary>
// See ADR-1610 decision 1.
// The JSON Web Key import of JsonWebKeyProjectionCatalogExtensions calls it, so the packages import public keys
// through that import instead of copies of their own (ADR-1715).
internal static class SecretKeyTypeDescriptorExtensions
{
    extension(ISecretKeyTypeDescriptor descriptor)
    {
        /// <summary>
        /// Imports the caller-supplied public key material and deserializes it into a <see cref="SecretKey"/>.
        /// </summary>
        /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
        /// <param name="parameters">The caller-supplied material to import.</param>
        /// <returns>The deserialized public <see cref="SecretKey"/>.</returns>
        /// <exception cref="ArgumentNullException">The descriptor is <c>null</c>.</exception>
        /// <exception cref="ArgumentException">The material is malformed, carries a private key, does not match the
        /// key type, or is in a format outside <see cref="ISecretKeyTypeDescriptor.PublicKeyImportFormats"/>.</exception>
        /// <exception cref="NotSupportedException">The key type imports no public key material.</exception>
        public SecretKey ImportPublicKey(KeyMetadata metadata, SecretKeyImportParameters parameters)
        {
            ArgumentNullException.ThrowIfNull(descriptor);

            using var keyMaterial = BufferFactory.CreateContiguousBufferWriter(isSensitive: false);
            IBufferWriter<byte> keyMaterialWriter = keyMaterial;
            var imported = descriptor.ImportPublicKeyMaterial(parameters, ref keyMaterialWriter);
            return descriptor.DeserializeKeyMaterial(
                metadata,
                imported.SecretEncoding,
                keyMaterial.WrittenSpan
            );
        }
    }
}
