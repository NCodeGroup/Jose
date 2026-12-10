// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json.Nodes;

namespace NCode.Jose.JsonWebKeys;

/// <summary>
/// Provides what the JSON Web Key projections of <c>NCode.Jose</c> share: the label of the PEM a public key is read
/// into, and the writing of an optional JSON Web Key member.
/// </summary>
// See ADR-1592.
internal static class JsonWebKeyProjectionSupport
{
    /// <summary>
    /// The label of the <c>PUBLIC KEY</c> PEM (RFC 7468 §13) that a projection reads a public JSON Web Key into.
    /// </summary>
    public const string PublicKeyPemLabel = "PUBLIC KEY";

    /// <summary>
    /// Sets the member <paramref name="name"/> of <paramref name="jwk"/> to <paramref name="value"/> when the value is
    /// neither <c>null</c> nor empty, and leaves the member out otherwise.
    /// </summary>
    /// <param name="jwk">The JSON Web Key being written.</param>
    /// <param name="name">The member's name, such as <c>kid</c>.</param>
    /// <param name="value">The member's value, or <c>null</c> when the key has none.</param>
    public static void AddIfPresent(JsonObject jwk, string name, string? value)
    {
        if (!string.IsNullOrEmpty(value))
            jwk[name] = value;
    }
}
