// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json.Nodes;
using NCode.Jwk;

namespace NCode.Jose.AotSmoke;

/// <summary>
/// Writes a JWK Set that holds an EC public key built from its members, reads it back, and compares the two.
/// </summary>
// See ADR-1647.
internal static class JwkSetRoundTrip
{
    /// <summary>
    /// Writes and reads the JWK Set.
    /// </summary>
    /// <returns><see langword="true"/> when the set reads back as written; otherwise, <see langword="false"/>.</returns>
    public static bool Run()
    {
        // The P-256 public key of RFC 7517 Appendix A.1.
        var members = new JsonObject
        {
            ["kty"] = "EC",
            ["crv"] = "P-256",
            ["x"] = "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
            ["y"] = "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
            ["use"] = "enc",
            ["kid"] = "1",
        };
        var key = new JsonWebKey(members);
        var json = new JsonWebKeySet([key]).ToJsonString();
        var read = JsonWebKeySet.Parse(json);

        return read.ToJsonString() == json
            && read.TryGetKey("1", out var readKey)
            && readKey is not null
            && readKey.ComputeThumbprint() == key.ComputeThumbprint();
    }
}
