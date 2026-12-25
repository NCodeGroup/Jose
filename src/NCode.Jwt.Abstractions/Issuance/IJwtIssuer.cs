// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.Issuance;

/// <summary>
/// Provides the ability to issue a JSON Web Token (JWT) in the JWS or JWE compact serialization format. See the
/// following RFCs for more information: https://datatracker.ietf.org/doc/html/rfc7519
/// https://datatracker.ietf.org/doc/html/rfc7515
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
[PublicAPI]
public interface IJwtIssuer
{
    /// <summary>
    /// Issues a JSON Web Token (JWT) in the JWS or JWE compact serialization format.
    /// </summary>
    /// <param name="parameters">The <see cref="JwtIssuanceParameters"/> instance that specifies how to issue the
    /// token.</param>
    /// <param name="cancellationToken">A token that cancels the issuance.</param>
    /// <returns>The issued JWT in compact serialization format.</returns>
    ValueTask<string> IssueAsync(
        JwtIssuanceParameters parameters,
        CancellationToken cancellationToken
    );
}
