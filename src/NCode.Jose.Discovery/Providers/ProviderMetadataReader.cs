// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Text.Json;
using NCode.Jose.Discovery.Transport;

namespace NCode.Jose.Discovery.Providers;

/// <summary>
/// Reads a fetched provider metadata document into <see cref="ProviderMetadata"/>. The document is used only when its
/// <c>issuer</c> is the one requested, and a member the library types that is of another JSON type or, for an address,
/// not an absolute <c>https</c> address refuses the whole document.
/// </summary>
// See ADR-1618 decisions 3 and 4.
internal static class ProviderMetadataReader
{
    /// <summary>
    /// Reads and checks a provider metadata document.
    /// </summary>
    /// <param name="document">The parsed metadata document.</param>
    /// <param name="address">The address the document was fetched from, for messages.</param>
    /// <param name="issuer">The configured issuer, which the document's <c>issuer</c> must equal.</param>
    /// <returns>The typed metadata.</returns>
    /// <exception cref="DiscoveryException">
    /// The document is not a JSON object, has no <c>issuer</c> string, names another issuer, or has a typed member of
    /// another JSON type or an address that is not an absolute <c>https</c> address.
    /// </exception>
    public static ProviderMetadata Read(JsonElement document, Uri address, string issuer)
    {
        if (document.ValueKind != JsonValueKind.Object)
        {
            throw CreateFailure(
                address,
                "is not a JSON object",
                DiscoveryFailureCodes.DocumentInvalid
            );
        }

        if (
            !document.TryGetProperty("issuer", out var issuerMember)
            || issuerMember.ValueKind != JsonValueKind.String
        )
        {
            throw CreateFailure(
                address,
                "has no 'issuer' string",
                DiscoveryFailureCodes.DocumentInvalid
            );
        }

        // The issuer is compared character for character, without normalization, as RFC 8414 section 3.3 and
        // OpenID Connect Discovery 1.0 section 4.3 require.
        var documentIssuer = issuerMember.GetString();
        if (!string.Equals(documentIssuer, issuer, StringComparison.Ordinal))
        {
            throw CreateFailure(
                address,
                "names another issuer than the one requested",
                DiscoveryFailureCodes.IssuerMismatch
            );
        }

        return new ProviderMetadata
        {
            Issuer = issuer,
            Document = document,
            JwksUri = ReadAddress(document, "jwks_uri", address),
            AuthorizationEndpoint = ReadAddress(document, "authorization_endpoint", address),
            TokenEndpoint = ReadAddress(document, "token_endpoint", address),
            UserInfoEndpoint = ReadAddress(document, "userinfo_endpoint", address),
            RegistrationEndpoint = ReadAddress(document, "registration_endpoint", address),
            IntrospectionEndpoint = ReadAddress(document, "introspection_endpoint", address),
            RevocationEndpoint = ReadAddress(document, "revocation_endpoint", address),
            EndSessionEndpoint = ReadAddress(document, "end_session_endpoint", address),
            PushedAuthorizationRequestEndpoint = ReadAddress(
                document,
                "pushed_authorization_request_endpoint",
                address
            ),
            ScopesSupported = ReadStrings(document, "scopes_supported", address),
            ResponseTypesSupported = ReadStrings(document, "response_types_supported", address),
            ResponseModesSupported = ReadStrings(document, "response_modes_supported", address),
            GrantTypesSupported = ReadStrings(document, "grant_types_supported", address),
            SubjectTypesSupported = ReadStrings(document, "subject_types_supported", address),
            TokenEndpointAuthMethodsSupported = ReadStrings(
                document,
                "token_endpoint_auth_methods_supported",
                address
            ),
            TokenEndpointAuthSigningAlgValuesSupported = ReadStrings(
                document,
                "token_endpoint_auth_signing_alg_values_supported",
                address
            ),
            IdTokenSigningAlgValuesSupported = ReadStrings(
                document,
                "id_token_signing_alg_values_supported",
                address
            ),
            RequestObjectSigningAlgValuesSupported = ReadStrings(
                document,
                "request_object_signing_alg_values_supported",
                address
            ),
            CodeChallengeMethodsSupported = ReadStrings(
                document,
                "code_challenge_methods_supported",
                address
            ),
            DPoPSigningAlgValuesSupported = ReadStrings(
                document,
                "dpop_signing_alg_values_supported",
                address
            ),
        };
    }

    /// <summary>
    /// Reads a member that is an absolute <c>https</c> address, or <c>null</c> when it is missing.
    /// </summary>
    /// <param name="document">The metadata document.</param>
    /// <param name="name">The name of the member.</param>
    /// <param name="address">The address the document was fetched from, for messages.</param>
    /// <returns>The member's address, or <see langword="null"/> when the document omits it.</returns>
    /// <exception cref="DiscoveryException">
    /// The member is not a string, or is not an absolute <c>https</c> address without user information or a fragment.
    /// </exception>
    private static Uri? ReadAddress(JsonElement document, string name, Uri address)
    {
        if (!document.TryGetProperty(name, out var member))
        {
            return null;
        }

        if (member.ValueKind != JsonValueKind.String)
        {
            throw CreateFailure(
                address,
                $"has a '{name}' that is not a string",
                DiscoveryFailureCodes.DocumentInvalid
            );
        }

        var text = member.GetString();
        if (!DiscoveryAddress.TryParse(text, out var parsed))
        {
            throw CreateFailure(
                address,
                $"has a '{name}' that is not an absolute https address without user information or a fragment",
                DiscoveryFailureCodes.AddressRefused
            );
        }

        return parsed;
    }

    /// <summary>
    /// Reads a member that is an array of strings, or <c>null</c> when it is missing.
    /// </summary>
    /// <param name="document">The metadata document.</param>
    /// <param name="name">The name of the member.</param>
    /// <param name="address">The address the document was fetched from, for messages.</param>
    /// <returns>The member's strings, or <see langword="null"/> when the document omits it.</returns>
    /// <exception cref="DiscoveryException">The member is not an array, or has an element that is not a string.</exception>
    private static ImmutableArray<string>? ReadStrings(
        JsonElement document,
        string name,
        Uri address
    )
    {
        if (!document.TryGetProperty(name, out var member))
        {
            return null;
        }

        if (member.ValueKind != JsonValueKind.Array)
        {
            throw CreateFailure(
                address,
                $"has a '{name}' that is not an array",
                DiscoveryFailureCodes.DocumentInvalid
            );
        }

        var length = member.GetArrayLength();
        var result = ImmutableArray.CreateBuilder<string>(length);
        foreach (var element in member.EnumerateArray())
        {
            if (element.ValueKind != JsonValueKind.String || element.GetString() is not { } text)
            {
                throw CreateFailure(
                    address,
                    $"has a '{name}' with an element that is not a string",
                    DiscoveryFailureCodes.DocumentInvalid
                );
            }

            result.Add(text);
        }

        return result.MoveToImmutable();
    }

    /// <summary>
    /// Creates a failure whose message names the metadata's address without its query.
    /// </summary>
    /// <param name="address">The address the document was fetched from.</param>
    /// <param name="reason">The reason the document is refused, which completes the sentence of the message.</param>
    /// <param name="failureCode">The stable code of the failure.</param>
    /// <returns>The failure to throw.</returns>
    private static DiscoveryException CreateFailure(Uri address, string reason, string failureCode)
    {
        var redacted = DiscoveryAddress.Redact(address);
        var message = $"The provider metadata at {redacted} {reason}.";
        return new DiscoveryException(message) { FailureCode = failureCode };
    }
}
