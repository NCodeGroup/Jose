// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.Profiles;

/// <summary>
/// The known values of the <c>client_assertion_type</c> parameter, which names the kind of assertion a client
/// authenticates with (<c>RFC 7521</c> §4.2). Values are compared ordinally.
/// </summary>
/// <seealso href="/guides/authenticate-clients-with-jwt-assertions/"/>
// See ADR-1641 decision 1.
[PublicAPI]
public static class ClientAssertionTypes
{
    /// <summary>
    /// The <c>client_assertion_type</c> of a JWT client assertion (<c>RFC 7523</c> §2.2), which a client sends with
    /// the assertion in its <c>client_assertion</c> parameter.
    /// </summary>
    public const string JwtBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
}
