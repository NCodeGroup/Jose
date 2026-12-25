// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.Profiles;

/// <summary>
/// The known event types of a security event token, the names of the members of its <c>events</c> claim
/// (<c>RFC 8417</c> §2.2). Values are compared ordinally.
/// </summary>
/// <seealso href="/guides/issue-and-validate-security-event-tokens/"/>
// See ADR-1641 decision 1.
[PublicAPI]
public static class SecurityEventTypes
{
    /// <summary>
    /// The event of a logout token, which asks the relying party to log out the sessions the token names
    /// (<c>OpenID Connect Back-Channel Logout 1.0</c> §2.4).
    /// </summary>
    public const string BackChannelLogout = "http://schemas.openid.net/event/backchannel-logout";
}
