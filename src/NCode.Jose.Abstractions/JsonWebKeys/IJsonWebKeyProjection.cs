// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jwk;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.JsonWebKeys;

/// <summary>
/// Projects the keys of one secret key type onto their JSON Web Key (RFC 7517) form: it exports a key's public half as
/// a <see cref="JsonWebKey"/> and reads a public JSON Web Key into the public key material the key model imports.
/// </summary>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
// See ADR-1592.
[PublicAPI]
public interface IJsonWebKeyProjection
{
    /// <summary>
    /// Gets the secret key type whose keys this projection serves, such as <c>rsa</c>.
    /// </summary>
    string KeyType { get; }

    /// <summary>
    /// Gets the JSON Web Key key type of the keys: its <c>kty</c> name, thumbprint members and private members.
    /// </summary>
    JsonWebKeyTypeDescriptor JwkKeyType { get; }

    /// <summary>
    /// Exports the public half of the key as a JSON Web Key carrying its <c>kid</c> and <c>use</c> and its <c>alg</c>,
    /// the algorithm of its metadata or, for an AKP key, its ML-DSA parameter set, or returns <c>null</c> when the key
    /// is not of <see cref="KeyType"/> or has no JSON Web Key form.
    /// </summary>
    /// <param name="secretKey">The key to export.</param>
    /// <returns>The public JSON Web Key, or <c>null</c> when the key has no JSON Web Key form.</returns>
    JsonWebKey? ExportPublicKey(SecretKey secretKey);

    /// <summary>
    /// Reads a public JSON Web Key into the key's <c>SubjectPublicKeyInfo</c> as a <c>PUBLIC KEY</c> PEM or, when it
    /// has an <c>x5c</c> member, the leaf certificate that carries it.
    /// </summary>
    /// <param name="element">The JSON Web Key as a JSON object.</param>
    /// <returns>The public key material to import with the key type's descriptor.</returns>
    /// <exception cref="ArgumentException">
    /// The element is not a JSON object, has another <c>kty</c>, carries a private member or has malformed members.
    /// </exception>
    /// <exception cref="NotSupportedException">The key type has no public key.</exception>
    SecretKeyImportParameters ReadPublicKey(JsonElement element);
}
