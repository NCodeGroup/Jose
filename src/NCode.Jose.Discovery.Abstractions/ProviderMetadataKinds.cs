// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Discovery;

/// <summary>
/// The known kinds of provider metadata. A kind is the well-known suffix of the address a provider's metadata is read
/// from.
/// </summary>
/// <remarks>
/// The kinds are an open vocabulary and are compared ordinally.
/// </remarks>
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
}
