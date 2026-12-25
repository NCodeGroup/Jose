// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Provides the readers of the OAuth 2.0 authorization parameters that a validated request object (<c>RFC 9101</c>) or
/// JWT secured authorization response (JARM) carries as claims, for <see cref="DecodedJwt"/>.
/// </summary>
/// <seealso href="/guides/secure-authorization-requests-and-responses/"/>
// See ADR-1643 decision 7.
[PublicAPI]
public static class AuthorizationParameterClaimExtensions
{
    /// <param name="decodedJwt">The <see cref="DecodedJwt"/> instance.</param>
    extension(DecodedJwt decodedJwt)
    {
        /// <summary>
        /// Gets the value of an authorization parameter that the token carries as a claim.
        /// </summary>
        /// <param name="parameterName">The name of the parameter, such as one of
        /// <see cref="AuthorizationParameterNames"/>.</param>
        /// <returns>The value, or <see langword="null"/> when the payload has no such claim.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="DecodedJwt"/> instance or
        /// <paramref name="parameterName"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException"><paramref name="parameterName"/> is empty.</exception>
        /// <exception cref="InvalidOperationException">The claim is not a JSON string.</exception>
        public string? GetAuthorizationParameter(string parameterName)
        {
            ArgumentNullException.ThrowIfNull(decodedJwt);
            ArgumentException.ThrowIfNullOrEmpty(parameterName);

            if (!decodedJwt.Payload.TryGetProperty(parameterName, out var parameter))
            {
                return null;
            }

            if (parameter.ValueKind != JsonValueKind.String)
            {
                throw new InvalidOperationException(
                    $"The '{parameterName}' claim is not a JSON string."
                );
            }

            return parameter.GetString();
        }

        /// <summary>
        /// Gets the <c>response_type</c> parameter of an authorization request (<c>RFC 6749</c> §3.1.1).
        /// </summary>
        /// <returns>The value, or <see langword="null"/> when the payload has no such claim.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="DecodedJwt"/> instance is
        /// <see langword="null"/>.</exception>
        /// <exception cref="InvalidOperationException">The claim is not a JSON string.</exception>
        public string? GetResponseType() =>
            decodedJwt.GetAuthorizationParameter(AuthorizationParameterNames.ResponseType);

        /// <summary>
        /// Gets the <c>redirect_uri</c> parameter of an authorization request (<c>RFC 6749</c> §3.1.2).
        /// </summary>
        /// <returns>The value, or <see langword="null"/> when the payload has no such claim.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="DecodedJwt"/> instance is
        /// <see langword="null"/>.</exception>
        /// <exception cref="InvalidOperationException">The claim is not a JSON string.</exception>
        public string? GetRedirectUri() =>
            decodedJwt.GetAuthorizationParameter(AuthorizationParameterNames.RedirectUri);

        /// <summary>
        /// Gets the <c>code</c> parameter of an authorization response, the authorization code
        /// (<c>RFC 6749</c> §4.1.2).
        /// </summary>
        /// <returns>The value, or <see langword="null"/> when the payload has no such claim, as in an error
        /// response.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="DecodedJwt"/> instance is
        /// <see langword="null"/>.</exception>
        /// <exception cref="InvalidOperationException">The claim is not a JSON string.</exception>
        public string? GetCode() =>
            decodedJwt.GetAuthorizationParameter(AuthorizationParameterNames.Code);

        /// <summary>
        /// Gets the <c>state</c> parameter of an authorization request or response (<c>RFC 6749</c> §4.1.1 and
        /// §4.1.2).
        /// </summary>
        /// <returns>The value, or <see langword="null"/> when the payload has no such claim.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="DecodedJwt"/> instance is
        /// <see langword="null"/>.</exception>
        /// <exception cref="InvalidOperationException">The claim is not a JSON string.</exception>
        public string? GetState() =>
            decodedJwt.GetAuthorizationParameter(AuthorizationParameterNames.State);

        /// <summary>
        /// Gets the <c>error</c> parameter of an error authorization response, the error code
        /// (<c>RFC 6749</c> §4.1.2.1).
        /// </summary>
        /// <returns>The value, or <see langword="null"/> when the payload has no such claim, as in a successful
        /// response.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="DecodedJwt"/> instance is
        /// <see langword="null"/>.</exception>
        /// <exception cref="InvalidOperationException">The claim is not a JSON string.</exception>
        public string? GetError() =>
            decodedJwt.GetAuthorizationParameter(AuthorizationParameterNames.Error);

        /// <summary>
        /// Gets the <c>error_description</c> parameter of an error authorization response
        /// (<c>RFC 6749</c> §4.1.2.1).
        /// </summary>
        /// <returns>The value, or <see langword="null"/> when the payload has no such claim.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="DecodedJwt"/> instance is
        /// <see langword="null"/>.</exception>
        /// <exception cref="InvalidOperationException">The claim is not a JSON string.</exception>
        public string? GetErrorDescription() =>
            decodedJwt.GetAuthorizationParameter(AuthorizationParameterNames.ErrorDescription);

        /// <summary>
        /// Gets the <c>error_uri</c> parameter of an error authorization response (<c>RFC 6749</c> §4.1.2.1).
        /// </summary>
        /// <returns>The value, or <see langword="null"/> when the payload has no such claim.</returns>
        /// <exception cref="ArgumentNullException">The <see cref="DecodedJwt"/> instance is
        /// <see langword="null"/>.</exception>
        /// <exception cref="InvalidOperationException">The claim is not a JSON string.</exception>
        public string? GetErrorUri() =>
            decodedJwt.GetAuthorizationParameter(AuthorizationParameterNames.ErrorUri);
    }
}
