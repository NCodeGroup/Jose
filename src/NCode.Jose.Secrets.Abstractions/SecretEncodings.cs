// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Jose.Secrets;

/// <summary>
/// Contains constants for the possible ways a secret's stored key material is encoded — an axis orthogonal to the
/// crypto family (<see cref="SecretKeyTypes"/>). A secret-key-type descriptor produces one of these when generating or
/// importing material and consumes it when deserializing, so public (SPKI) and private (PKCS#8) asymmetric material are
/// distinguished unambiguously.
/// </summary>
// See ADR-1560.
[PublicAPI]
[ExcludeFromCodeCoverage]
public static class SecretEncodings
{
    /// <summary>
    /// Indicates that the stored material is the raw bytes of a <c>symmetric</c> key.
    /// </summary>
    public const string SymmetricRaw = "symmetric_raw";

    /// <summary>
    /// Indicates that the stored material is an asymmetric <b>private</b> key encoded as <c>PKCS#8</c> DER.
    /// </summary>
    public const string Pkcs8 = "pkcs8";

    /// <summary>
    /// Indicates that the stored material is an asymmetric <b>public</b> key encoded as <c>SubjectPublicKeyInfo</c>
    /// (SPKI) DER.
    /// </summary>
    public const string Spki = "spki";

    /// <summary>
    /// Indicates that the stored material is an <c>X.509</c> certificate encoded as DER. The certificate carries a
    /// public key only (a relying party's registered certificate).
    /// </summary>
    public const string X509 = "x509";

    /// <summary>
    /// Indicates that the stored material is a self-describing, one-way <b>verifier</b> of a shared secret, such as a
    /// <c>client_secret</c> that is only ever compared: it confirms a presented secret and the secret cannot be read
    /// back from it. A verifier is not key material; it is still stored encrypted, like every encoding that is not
    /// public.
    /// </summary>
    // See [NCodeGroup/identity ADR-1391](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1391-a-client-secret-is-a-one-way-verifier-unless-its-method-keys-from-its-utf-8-octets.md).
    public const string Verifier = "verifier";

    /// <summary>
    /// Indicates that the stored value is the text form of a reference to a key that a key management service holds.
    /// The private key never leaves the service, so the value is not secret material and is stored without encryption.
    /// </summary>
    // See [NCodeGroup/identity ADR-1471](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1471-a-tenants-signing-and-encryption-keys-can-be-held-in-a-key-management-service.md).
    public const string Remote = "remote";

    /// <summary>
    /// Determines whether a secret encoding holds only public key material, which is stored without encryption. Every
    /// other encoding holds private or symmetric material and is always stored encrypted.
    /// </summary>
    /// <param name="secretEncoding">The secret encoding to evaluate.</param>
    /// <returns>
    /// <see langword="true"/> when <paramref name="secretEncoding"/> is <see cref="Spki"/> or <see cref="X509"/>;
    /// otherwise, <see langword="false"/>.
    /// </returns>
    // See [NCodeGroup/identity ADR-1235](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1235-stored-secrets-and-grant-payloads-are-protected-by-a-key-hierarchy-under-an-external-root-key.md).
    public static bool IsPublic(string secretEncoding)
    {
        ArgumentNullException.ThrowIfNull(secretEncoding);

        return string.Equals(secretEncoding, Spki, StringComparison.Ordinal)
            || string.Equals(secretEncoding, X509, StringComparison.Ordinal);
    }

    /// <summary>
    /// Determines whether a secret encoding holds a reference to a key that a key management service holds.
    /// </summary>
    /// <param name="secretEncoding">The secret encoding to evaluate.</param>
    /// <returns>
    /// <see langword="true"/> when <paramref name="secretEncoding"/> is <see cref="Remote"/>; otherwise,
    /// <see langword="false"/>.
    /// </returns>
    // See [NCodeGroup/identity ADR-1471](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1471-a-tenants-signing-and-encryption-keys-can-be-held-in-a-key-management-service.md).
    public static bool IsRemote(string secretEncoding)
    {
        ArgumentNullException.ThrowIfNull(secretEncoding);

        return string.Equals(secretEncoding, Remote, StringComparison.Ordinal);
    }

    /// <summary>
    /// Determines whether a secret encoding holds no secret material, so the value is stored without encryption: public
    /// key material or a reference to a key that a key management service holds.
    /// </summary>
    /// <param name="secretEncoding">The secret encoding to evaluate.</param>
    /// <returns>
    /// <see langword="true"/> when <see cref="IsPublic"/> or <see cref="IsRemote"/> is <see langword="true"/> for
    /// <paramref name="secretEncoding"/>; otherwise, <see langword="false"/>.
    /// </returns>
    // See [NCodeGroup/identity ADR-1471](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1471-a-tenants-signing-and-encryption-keys-can-be-held-in-a-key-management-service.md).
    public static bool IsUnprotected(string secretEncoding) =>
        IsPublic(secretEncoding) || IsRemote(secretEncoding);

    /// <summary>
    /// Determines whether a secret encoding holds a one-way verifier of a shared secret rather than key material.
    /// </summary>
    /// <param name="secretEncoding">The secret encoding to evaluate.</param>
    /// <returns>
    /// <see langword="true"/> when <paramref name="secretEncoding"/> is <see cref="Verifier"/>; otherwise,
    /// <see langword="false"/>.
    /// </returns>
    // See [NCodeGroup/identity ADR-1391](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1391-a-client-secret-is-a-one-way-verifier-unless-its-method-keys-from-its-utf-8-octets.md).
    public static bool IsVerifier(string secretEncoding)
    {
        ArgumentNullException.ThrowIfNull(secretEncoding);

        return string.Equals(secretEncoding, Verifier, StringComparison.Ordinal);
    }
}
