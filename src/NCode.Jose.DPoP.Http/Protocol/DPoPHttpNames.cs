// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.DPoP.Http.Protocol;

// RFC 9449 §4.1, §7.1, §8 and §9; see ADR-1717.
/// <summary>
/// Provides the names of the headers, the authentication scheme and the error that DPoP uses on HTTP.
/// </summary>
/// <seealso href="/guides/send-dpop-proofs/"/>
[PublicAPI]
public static class DPoPHttpNames
{
    /// <summary>
    /// The name of the request header that carries the proof, <c>DPoP</c>.
    /// </summary>
    public const string ProofHeader = "DPoP";

    /// <summary>
    /// The name of the response header that carries the server's nonce, <c>DPoP-Nonce</c>.
    /// </summary>
    public const string NonceHeader = "DPoP-Nonce";

    /// <summary>
    /// The authentication scheme of a DPoP-bound access token, <c>DPoP</c>.
    /// </summary>
    public const string Scheme = "DPoP";

    /// <summary>
    /// The name of the challenge parameter that carries the error code, <c>error</c>.
    /// </summary>
    public const string ErrorName = "error";

    /// <summary>
    /// The error code with which a server asks for a proof that holds its nonce, <c>use_dpop_nonce</c>.
    /// </summary>
    public const string UseNonceError = "use_dpop_nonce";
}
