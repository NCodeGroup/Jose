// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using JetBrains.Annotations;
using NCode.Secrets.Keys;

namespace NCode.Jose.Discovery;

/// <summary>
/// The metadata of an OAuth 2.0 authorization server or OpenID Connect provider, read from a document whose
/// <c>issuer</c> is the one requested. The members the library uses are typed, each <see langword="null"/> when the
/// document omits it, and every member stays readable by name from <see cref="Document"/>.
/// </summary>
/// <seealso href="/guides/discover-a-provider/"/>
[PublicAPI]
public sealed class ProviderMetadata
{
    /// <summary>
    /// Gets the <c>issuer</c> member, which equals the issuer requested.
    /// </summary>
    public required string Issuer { get; init; }

    /// <summary>
    /// Gets the whole document, a JSON object whose members, the typed ones included, are readable by name.
    /// </summary>
    public required JsonElement Document { get; init; }

    /// <summary>
    /// Gets the <c>jwks_uri</c> member, or <see langword="null"/> when the document omits it.
    /// </summary>
    public Uri? JwksUri { get; init; }

    /// <summary>
    /// Gets the importable public keys of the <c>jwks</c> member that a document of the kind
    /// <see cref="ProviderMetadataKinds.JwtVcIssuer"/> holds in place of <c>jwks_uri</c>, or <see langword="null"/>
    /// when the document omits it or is of another kind.
    /// </summary>
    // See ADR-1652 decision 2.
    [Experimental("NCJEXP0001")]
    public IReadOnlyCollection<SecretKey>? Jwks { get; init; }

    /// <summary>
    /// Gets the <c>authorization_endpoint</c> member, or <see langword="null"/> when the document omits it.
    /// </summary>
    public Uri? AuthorizationEndpoint { get; init; }

    /// <summary>
    /// Gets the <c>token_endpoint</c> member, or <see langword="null"/> when the document omits it.
    /// </summary>
    public Uri? TokenEndpoint { get; init; }

    /// <summary>
    /// Gets the <c>userinfo_endpoint</c> member, or <see langword="null"/> when the document omits it.
    /// </summary>
    public Uri? UserInfoEndpoint { get; init; }

    /// <summary>
    /// Gets the <c>registration_endpoint</c> member, or <see langword="null"/> when the document omits it.
    /// </summary>
    public Uri? RegistrationEndpoint { get; init; }

    /// <summary>
    /// Gets the <c>introspection_endpoint</c> member, or <see langword="null"/> when the document omits it.
    /// </summary>
    public Uri? IntrospectionEndpoint { get; init; }

    /// <summary>
    /// Gets the <c>revocation_endpoint</c> member, or <see langword="null"/> when the document omits it.
    /// </summary>
    public Uri? RevocationEndpoint { get; init; }

    /// <summary>
    /// Gets the <c>end_session_endpoint</c> member, or <see langword="null"/> when the document omits it.
    /// </summary>
    public Uri? EndSessionEndpoint { get; init; }

    /// <summary>
    /// Gets the <c>pushed_authorization_request_endpoint</c> member, or <see langword="null"/> when the document omits
    /// it.
    /// </summary>
    public Uri? PushedAuthorizationRequestEndpoint { get; init; }

    /// <summary>
    /// Gets the <c>scopes_supported</c> member, or <see langword="null"/> when the document omits it.
    /// </summary>
    public ImmutableArray<string>? ScopesSupported { get; init; }

    /// <summary>
    /// Gets the <c>response_types_supported</c> member, or <see langword="null"/> when the document omits it.
    /// </summary>
    public ImmutableArray<string>? ResponseTypesSupported { get; init; }

    /// <summary>
    /// Gets the <c>response_modes_supported</c> member, or <see langword="null"/> when the document omits it.
    /// </summary>
    public ImmutableArray<string>? ResponseModesSupported { get; init; }

    /// <summary>
    /// Gets the <c>grant_types_supported</c> member, or <see langword="null"/> when the document omits it.
    /// </summary>
    public ImmutableArray<string>? GrantTypesSupported { get; init; }

    /// <summary>
    /// Gets the <c>subject_types_supported</c> member, or <see langword="null"/> when the document omits it.
    /// </summary>
    public ImmutableArray<string>? SubjectTypesSupported { get; init; }

    /// <summary>
    /// Gets the <c>token_endpoint_auth_methods_supported</c> member, or <see langword="null"/> when the document omits
    /// it.
    /// </summary>
    public ImmutableArray<string>? TokenEndpointAuthMethodsSupported { get; init; }

    /// <summary>
    /// Gets the <c>token_endpoint_auth_signing_alg_values_supported</c> member, or <see langword="null"/> when the
    /// document omits it.
    /// </summary>
    public ImmutableArray<string>? TokenEndpointAuthSigningAlgValuesSupported { get; init; }

    /// <summary>
    /// Gets the <c>id_token_signing_alg_values_supported</c> member, or <see langword="null"/> when the document omits
    /// it.
    /// </summary>
    public ImmutableArray<string>? IdTokenSigningAlgValuesSupported { get; init; }

    /// <summary>
    /// Gets the <c>request_object_signing_alg_values_supported</c> member, or <see langword="null"/> when the document
    /// omits it.
    /// </summary>
    public ImmutableArray<string>? RequestObjectSigningAlgValuesSupported { get; init; }

    /// <summary>
    /// Gets the <c>code_challenge_methods_supported</c> member, or <see langword="null"/> when the document omits it.
    /// </summary>
    public ImmutableArray<string>? CodeChallengeMethodsSupported { get; init; }

    /// <summary>
    /// Gets the <c>dpop_signing_alg_values_supported</c> member, or <see langword="null"/> when the document omits it.
    /// </summary>
    public ImmutableArray<string>? DPoPSigningAlgValuesSupported { get; init; }
}
