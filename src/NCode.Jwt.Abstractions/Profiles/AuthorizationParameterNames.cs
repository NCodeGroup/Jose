// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.Profiles;

/// <summary>
/// The names of the OAuth 2.0 authorization request and response parameters that a request object (<c>RFC 9101</c>)
/// and a JWT secured authorization response (JARM) carry as claims. Names are compared ordinally.
/// </summary>
/// <seealso href="/guides/secure-authorization-requests-and-responses/"/>
// See ADR-1641 decision 1.
[PublicAPI]
public static class AuthorizationParameterNames
{
    /// <summary>
    /// The <c>code</c> parameter of an authorization response: the authorization code (<c>RFC 6749</c> §4.1.2).
    /// </summary>
    public const string Code = "code";

    /// <summary>
    /// The <c>error</c> parameter of an error authorization response: the error code (<c>RFC 6749</c> §4.1.2.1).
    /// </summary>
    public const string Error = "error";

    /// <summary>
    /// The <c>error_description</c> parameter of an error authorization response: a human-readable description of the
    /// error (<c>RFC 6749</c> §4.1.2.1).
    /// </summary>
    public const string ErrorDescription = "error_description";

    /// <summary>
    /// The <c>error_uri</c> parameter of an error authorization response: a URI of a page that describes the error
    /// (<c>RFC 6749</c> §4.1.2.1).
    /// </summary>
    public const string ErrorUri = "error_uri";

    /// <summary>
    /// The <c>redirect_uri</c> parameter of an authorization request: where the server sends the response
    /// (<c>RFC 6749</c> §3.1.2).
    /// </summary>
    public const string RedirectUri = "redirect_uri";

    /// <summary>
    /// The <c>request</c> parameter, which carries a request object by value (<c>RFC 9101</c> §5) and which a request
    /// object must not hold.
    /// </summary>
    public const string Request = "request";

    /// <summary>
    /// The <c>request_uri</c> parameter, which carries a request object by reference (<c>RFC 9101</c> §5) and which a
    /// request object must not hold.
    /// </summary>
    public const string RequestUri = "request_uri";

    /// <summary>
    /// The <c>response_type</c> parameter of an authorization request: the response the client asks for
    /// (<c>RFC 6749</c> §3.1.1).
    /// </summary>
    public const string ResponseType = "response_type";

    /// <summary>
    /// The <c>state</c> parameter of an authorization request and its response: the opaque value the client uses to
    /// bind the response to the request (<c>RFC 6749</c> §4.1.1 and §4.1.2).
    /// </summary>
    public const string State = "state";
}
