// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Site.Reference;

/// <summary>
/// The specification that defines each JOSE algorithm the packages register, cited as
/// <see cref="AlgorithmSpecifications"/> says (ADR-1691).
/// </summary>
internal static class JoseAlgorithmSpecifications
{
    /// <summary>
    /// Gets the specification of each JOSE algorithm, by its <c>alg</c>, <c>enc</c> or
    /// <c>zip</c> identifier.
    /// </summary>
    public static Dictionary<string, string> ByName { get; } =
        new(StringComparer.Ordinal)
        {
            ["HS256"] = "RFC 7518 §3.2",
            ["HS384"] = "RFC 7518 §3.2",
            ["HS512"] = "RFC 7518 §3.2",
            ["RS256"] = "RFC 7518 §3.3",
            ["RS384"] = "RFC 7518 §3.3",
            ["RS512"] = "RFC 7518 §3.3",
            ["PS256"] = "RFC 7518 §3.5",
            ["PS384"] = "RFC 7518 §3.5",
            ["PS512"] = "RFC 7518 §3.5",
            ["ES256"] = "RFC 7518 §3.4",
            ["ES384"] = "RFC 7518 §3.4",
            ["ES512"] = "RFC 7518 §3.4",
            ["ES256K"] = "RFC 8812 §3.2",
            ["ML-DSA-44"] = "RFC 9964 §5",
            ["ML-DSA-65"] = "RFC 9964 §5",
            ["ML-DSA-87"] = "RFC 9964 §5",
            ["EdDSA"] = "RFC 8037 §3.1",
            ["Ed25519"] = "RFC 9864 §2.2",
            ["Ed448"] = "RFC 9864 §2.2",
            ["dir"] = "RFC 7518 §4.5",
            ["A128KW"] = "RFC 7518 §4.4",
            ["A192KW"] = "RFC 7518 §4.4",
            ["A256KW"] = "RFC 7518 §4.4",
            ["A128GCMKW"] = "RFC 7518 §4.7",
            ["A192GCMKW"] = "RFC 7518 §4.7",
            ["A256GCMKW"] = "RFC 7518 §4.7",
            ["RSA-OAEP"] = "RFC 7518 §4.3",
            ["RSA-OAEP-256"] = "RFC 7518 §4.3",
            ["RSA-OAEP-384"] = AlgorithmSpecifications.WebCrypto,
            ["RSA-OAEP-512"] = AlgorithmSpecifications.WebCrypto,
            ["ECDH-ES"] = "RFC 7518 §4.6, RFC 8037 §3.2",
            ["ECDH-ES+A128KW"] = "RFC 7518 §4.6, RFC 8037 §3.2",
            ["ECDH-ES+A192KW"] = "RFC 7518 §4.6, RFC 8037 §3.2",
            ["ECDH-ES+A256KW"] = "RFC 7518 §4.6, RFC 8037 §3.2",
            ["PBES2-HS256+A128KW"] = "RFC 7518 §4.8",
            ["PBES2-HS384+A192KW"] = "RFC 7518 §4.8",
            ["PBES2-HS512+A256KW"] = "RFC 7518 §4.8",
            ["A128CBC-HS256"] = "RFC 7518 §5.2",
            ["A192CBC-HS384"] = "RFC 7518 §5.2",
            ["A256CBC-HS512"] = "RFC 7518 §5.2",
            ["A128GCM"] = "RFC 7518 §5.3",
            ["A192GCM"] = "RFC 7518 §5.3",
            ["A256GCM"] = "RFC 7518 §5.3",
            ["DEF"] = "RFC 7516 §4.1.3",
        };
}
