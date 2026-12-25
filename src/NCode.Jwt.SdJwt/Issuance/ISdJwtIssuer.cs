// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.SdJwt.Issuance;

/// <summary>
/// Issues Selective Disclosure JWTs (RFC 9901 §5): each disclosable claim is moved into a salted disclosure and its
/// digest written in its place, decoys are added where asked, the holder key is written to <c>cnf</c>, and the payload
/// is signed as a compact JWS.
/// </summary>
/// <seealso href="/guides/sd-jwt/"/>
[PublicAPI]
public interface ISdJwtIssuer
{
    /// <summary>
    /// Issues a Selective Disclosure JWT.
    /// </summary>
    /// <param name="parameters">The claims, the disclosable claims and the signing key.</param>
    /// <param name="cancellationToken">A token that cancels the issuance.</param>
    /// <returns>The issued SD-JWT with every disclosure, whose <see cref="SelectiveDisclosureJwt.ToString"/> is the
    /// combined format handed to the holder.</returns>
    /// <exception cref="ArgumentException">The parameters are not usable: the signing key is not asymmetric, the claims
    /// are not an object or use a reserved name, a disclosable path is malformed or names nothing, a profile
    /// requirement is not met, the digest algorithm is not registered, or the holder key carries private
    /// material.</exception>
    ValueTask<SelectiveDisclosureJwt> IssueAsync(
        SdJwtIssuanceParameters parameters,
        CancellationToken cancellationToken
    );
}
