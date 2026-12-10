// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jwk;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.JsonWebKeys;

/// <summary>
/// The <see cref="IJsonWebKeyProjection"/> for symmetric keys: a symmetric key has no public half, so it exports no
/// JSON Web Key and reads none.
/// </summary>
// See ADR-1592.
internal sealed class SymmetricJsonWebKeyProjection : IJsonWebKeyProjection
{
    /// <inheritdoc />
    public string KeyType => SecretKeyTypes.Symmetric;

    /// <inheritdoc />
    public JsonWebKeyTypeDescriptor JwkKeyType => JsonWebKeyTypeDescriptors.Oct;

    /// <inheritdoc />
    public JsonWebKey? ExportPublicKey(SecretKey secretKey) => null;

    /// <inheritdoc />
    public SecretKeyImportParameters ReadPublicKey(JsonElement element) =>
        throw new NotSupportedException(
            $"The '{KeyType}' key type has no public key to read from a JSON Web Key."
        );
}
