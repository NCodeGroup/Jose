// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jwt.AspNetCore.Authentication;

/// <summary>
/// Describes what the <c>Authorization</c> header of a request holds for the <c>Bearer</c> scheme.
/// </summary>
internal enum BearerTokenStatus
{
    /// <summary>
    /// The request has no <c>Authorization</c> header, or its header is of another scheme.
    /// </summary>
    None,

    /// <summary>
    /// The request has one <c>Authorization</c> header holding one bearer token.
    /// </summary>
    Found,

    /// <summary>
    /// The request has two or more <c>Authorization</c> values, a blank one, or <c>Bearer</c> without a token of
    /// the <c>b64token</c> syntax.
    /// </summary>
    Malformed,
}
