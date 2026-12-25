// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Jose.Discovery;

/// <summary>
/// The known kinds of provider metadata. A kind is the well-known suffix of the address a provider's metadata is read
/// from.
/// </summary>
/// <remarks>
/// The kinds are an open vocabulary and are compared ordinally.
/// </remarks>
/// <seealso href="/guides/discover-a-provider/"/>
[PublicAPI]
public static class ProviderMetadataKinds
{
    /// <summary>
    /// An OpenID Connect provider's metadata, at the issuer followed by <c>/.well-known/openid-configuration</c>; this
    /// is the default kind.
    /// </summary>
    public const string OpenIdConfiguration = "openid-configuration";

    /// <summary>
    /// An OAuth 2.0 authorization server's metadata, at <c>/.well-known/oauth-authorization-server</c> inserted between
    /// the issuer's host and its path.
    /// </summary>
    public const string OAuthAuthorizationServer = "oauth-authorization-server";

    /// <summary>
    /// The JWT VC Issuer Metadata of an SD-JWT VC issuer, at <c>/.well-known/jwt-vc-issuer</c> inserted between the
    /// issuer's host and its path, which holds the issuer's keys in exactly one of <c>jwks_uri</c> and <c>jwks</c>
    /// (draft-ietf-oauth-sd-jwt-vc-28 §4).
    /// </summary>
    // See ADR-1652 decisions 1 and 2.
    [Experimental("NCJEXP0001")]
    public const string JwtVcIssuer = "jwt-vc-issuer";
}
