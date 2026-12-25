// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Replay;

namespace NCode.Jose.DPoP;

/// <summary>
/// Builds the key under which a DPoP proof is recorded in the replay cache.
/// </summary>
// See ADR-1629.
internal static class DPoPReplayKey
{
    /// <summary>
    /// The purpose that starts a DPoP proof's replay key, which keeps it apart from a JWT's key in a shared cache.
    /// </summary>
    private const string Purpose = "dpop";

    // See ADR-1629 decisions 1 and 3.
    /// <summary>
    /// Builds the replay key: <c>dpop:</c> and the base64url SHA-256 of the length-prefixed parts.
    /// </summary>
    /// <param name="jwkThumbprint">The thumbprint of the key that signed the proof.</param>
    /// <param name="jti">The proof's <c>jti</c>.</param>
    /// <returns>The replay key.</returns>
    public static string Create(string jwkThumbprint, string jti) =>
        ReplayKey.Create(Purpose, jwkThumbprint, jti);
}
