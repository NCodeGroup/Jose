// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.JsonWebKeys;

/// <summary>
/// The codes of a failed public JSON Web Key import, carried on <see cref="JsonWebKeyImportResult.FailureCode"/> so a
/// caller maps a failure to its own error without matching on the text of the failure reason.
/// </summary>
/// <remarks>Codes are compared ordinally.</remarks>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
// See ADR-1715.
[PublicAPI]
public static class JsonWebKeyImportFailureCodes
{
    /// <summary>
    /// The JSON Web Key has no <c>kty</c> member, or its <c>kty</c> is not a non-empty string.
    /// </summary>
    public const string InvalidKeyType = "invalid_key_type";

    /// <summary>
    /// No registered projection reads the key's <c>kty</c>, or no registered secret key type imports the key type of
    /// its projection.
    /// </summary>
    public const string UnsupportedKeyType = "unsupported_key_type";

    /// <summary>
    /// The key's type is symmetric, so it has no public key to import.
    /// </summary>
    public const string SymmetricKeyType = "symmetric_key_type";

    /// <summary>
    /// The JSON Web Key carries a member that its key type, or a standard key type, holds private.
    /// </summary>
    public const string PrivateKeyMaterial = "private_key_material";

    /// <summary>
    /// The JSON Web Key breaks a rule of a JSON Web Key, such as a string that escapes half of a UTF-16 surrogate pair.
    /// </summary>
    public const string InvalidJsonWebKey = "invalid_json_web_key";

    /// <summary>
    /// The JSON Web Key's members are not a valid public key of its key type, such as a point that is not on the
    /// curve.
    /// </summary>
    public const string InvalidPublicKey = "invalid_public_key";
}
