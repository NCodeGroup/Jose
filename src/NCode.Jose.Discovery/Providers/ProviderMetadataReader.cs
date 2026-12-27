// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Text.Json;
using NCode.Jose.Discovery.KeySets;
using NCode.Jose.Discovery.Transport;
using NCode.Secrets.Keys;

namespace NCode.Jose.Discovery.Providers;

/// <summary>
/// Reads a fetched provider metadata document into <see cref="ProviderMetadata"/>. The document is used only when its
/// <c>issuer</c> is the one requested, and a member the library types that is of another JSON type or, for an address,
/// neither an absolute <c>https</c> address nor, where its source allows it, an <c>http</c> address on a loopback host
/// refuses the whole document.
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
    /// <param name="kind">The kind of the metadata, one of the <see cref="ProviderMetadataKinds"/>, which says whether
    /// the document's <c>jwks</c> is read.</param>
    /// <param name="keySetReader">The reader that screens and imports the keys of a <c>jwks</c>.</param>
    /// <returns>The typed metadata.</returns>
    /// <exception cref="DiscoveryException">
    /// The document is not a JSON object, has no <c>issuer</c> string, names another issuer, has a typed member of
    /// another JSON type or an address that is neither an absolute <c>https</c> address nor, with
    /// <c>allowLoopbackHttp</c>, an <c>http</c> address on a loopback host, or, for JWT VC Issuer Metadata,
    /// holds both or neither of <c>jwks_uri</c> and <c>jwks</c> or a <c>jwks</c> the key set reader refuses.
    /// </exception>
    public static ProviderMetadata Read(
        JsonElement document,
        Uri address,
        string issuer,
        string kind,
        JsonWebKeySetReader keySetReader
    ) => Read(document, address, issuer, kind, keySetReader, allowLoopbackHttp: false);

    /// <summary>
    /// Reads and checks a provider metadata document, accepting as its addresses an <c>http</c> address on a
    /// loopback host when <paramref name="allowLoopbackHttp"/> is set.
    /// </summary>
    /// <param name="document">The parsed metadata document.</param>
    /// <param name="address">The address the document was fetched from, for messages.</param>
    /// <param name="issuer">The configured issuer, which the document's <c>issuer</c> must equal.</param>
    /// <param name="kind">The kind of the metadata, one of the <see cref="ProviderMetadataKinds"/>, which says whether
    /// the document's <c>jwks</c> is read.</param>
    /// <param name="keySetReader">The reader that screens and imports the keys of a <c>jwks</c>.</param>
    /// <param name="allowLoopbackHttp">
    /// <see langword="true"/> to accept an <c>http</c> address on a loopback host as an address member.
    /// </param>
    /// <returns>The typed metadata.</returns>
    /// <exception cref="DiscoveryException">
    /// The document is not acceptable, as the overload without <paramref name="allowLoopbackHttp"/> says.
    /// </exception>
    // See ADR-1728 decision 2.
    public static ProviderMetadata Read(
        JsonElement document,
        Uri address,
        string issuer,
        string kind,
        JsonWebKeySetReader keySetReader,
        bool allowLoopbackHttp
    )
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

        // A JWT VC Issuer Metadata document holds exactly one of jwks_uri and jwks (draft-ietf-oauth-sd-jwt-vc-28
        // §4.2), and a jwks is screened and imported as a fetched key set is. See ADR-1652 decision 2.
        var jwks = string.Equals(kind, ProviderMetadataKinds.JwtVcIssuer, StringComparison.Ordinal)
            ? ReadJwks(document, address, keySetReader)
            : null;

        return new ProviderMetadata
        {
            Issuer = issuer,
            Document = document,
            JwksUri = ReadAddress(document, allowLoopbackHttp, "jwks_uri", address),
            Jwks = jwks,
            AuthorizationEndpoint = ReadAddress(
                document,
                allowLoopbackHttp,
                "authorization_endpoint",
                address
            ),
            TokenEndpoint = ReadAddress(document, allowLoopbackHttp, "token_endpoint", address),
            UserInfoEndpoint = ReadAddress(
                document,
                allowLoopbackHttp,
                "userinfo_endpoint",
                address
            ),
            RegistrationEndpoint = ReadAddress(
                document,
                allowLoopbackHttp,
                "registration_endpoint",
                address
            ),
            IntrospectionEndpoint = ReadAddress(
                document,
                allowLoopbackHttp,
                "introspection_endpoint",
                address
            ),
            RevocationEndpoint = ReadAddress(
                document,
                allowLoopbackHttp,
                "revocation_endpoint",
                address
            ),
            EndSessionEndpoint = ReadAddress(
                document,
                allowLoopbackHttp,
                "end_session_endpoint",
                address
            ),
            PushedAuthorizationRequestEndpoint = ReadAddress(
                document,
                allowLoopbackHttp,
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
    /// Reads the <c>jwks</c> of a JWT VC Issuer Metadata document, which holds exactly one of <c>jwks_uri</c> and
    /// <c>jwks</c>.
    /// </summary>
    /// <param name="document">The metadata document.</param>
    /// <param name="address">The address the document was fetched from, for messages.</param>
    /// <param name="keySetReader">The reader that screens and imports the keys.</param>
    /// <returns>The importable public keys of the <c>jwks</c>, or <see langword="null"/> when the document holds a
    /// <c>jwks_uri</c> instead.</returns>
    /// <exception cref="DiscoveryException">The document holds both or neither member, or the <c>jwks</c> is not a key
    /// set the reader accepts.</exception>
    private static IReadOnlyCollection<SecretKey>? ReadJwks(
        JsonElement document,
        Uri address,
        JsonWebKeySetReader keySetReader
    )
    {
        var hasJwksUri = document.TryGetProperty("jwks_uri", out _);
        var hasJwks = document.TryGetProperty("jwks", out var jwks);
        if (hasJwksUri && hasJwks)
        {
            throw CreateFailure(
                address,
                "holds both 'jwks_uri' and 'jwks'",
                DiscoveryFailureCodes.DocumentInvalid
            );
        }

        if (!hasJwksUri && !hasJwks)
        {
            throw CreateFailure(
                address,
                "holds neither 'jwks_uri' nor 'jwks'",
                DiscoveryFailureCodes.DocumentInvalid
            );
        }

        return hasJwksUri ? null : keySetReader.Read(jwks, address);
    }

    /// <summary>
    /// Reads a member that is an absolute <c>https</c> address, or, when <paramref name="allowLoopbackHttp"/> is set,
    /// an <c>http</c> address on a loopback host, or <c>null</c> when it is missing.
    /// </summary>
    /// <param name="document">The metadata document.</param>
    /// <param name="allowLoopbackHttp">
    /// <see langword="true"/> to accept an <c>http</c> address on a loopback host.
    /// </param>
    /// <param name="name">The name of the member.</param>
    /// <param name="address">The address the document was fetched from, for messages.</param>
    /// <returns>The member's address, or <see langword="null"/> when the document omits it.</returns>
    /// <exception cref="DiscoveryException">
    /// The member is not a string, or is not an address that <c>DiscoveryAddress.TryParse</c> accepts: an absolute
    /// <c>https</c> address without user information or a fragment, or, when <paramref name="allowLoopbackHttp"/> is
    /// set, such an <c>http</c> address on a loopback host.
    /// </exception>
    private static Uri? ReadAddress(
        JsonElement document,
        bool allowLoopbackHttp,
        string name,
        Uri address
    )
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
        if (!DiscoveryAddress.TryParse(text, allowLoopbackHttp, out var parsed))
        {
            throw CreateFailure(
                address,
                $"has a '{name}' that is neither an absolute https address nor an http address on a loopback host that its source allows, without user information or a fragment",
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
