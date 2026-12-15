// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Options;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Json;
using NCode.Jose.JsonWebKeys;
using NCode.Jose.StatusLists;
using NCode.Jwk;
using NCode.Jwt.SdJwt.Digests;
using NCode.Jwt.SdJwt.Options;
using NCode.Jwt.SdJwt.Profiles;
using NCode.Jwt.SdJwt.Telemetry;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Jwt.SdJwt.Issuance;

/// <summary>
/// Provides the default implementation of <see cref="ISdJwtIssuer"/>. The claims are walked depth first, so a
/// disclosable claim inside another disclosable claim is replaced by its digest before the outer claim is moved into
/// its own disclosure, which is the recursive structure of RFC 9901 §5.2.4. Each <c>_sd</c> array is sorted so the
/// order of its digests reveals nothing about the claims, and the issuer-signed JWT is encoded by the JOSE serializer.
/// A protected top-level claim, by the format's own rule or the profile's, is never made disclosable in whole or in
/// part, and the claims may nest no deeper than the limit the verifier enforces on the resolved claims, so the verifier
/// accepts every SD-JWT the issuer makes.
/// </summary>
/// <param name="joseSerializer">The JOSE serializer that signs the issuer-signed JWT.</param>
/// <param name="digestAlgorithmCatalog">The registered hash algorithms.</param>
/// <param name="secretKeyTypeCatalog">
/// The registered secret key types, which say whether the holder key is asymmetric.
/// </param>
/// <param name="jsonWebKeyProjectionCatalog">
/// The registered JSON Web Key projections, which screen the holder key.
/// </param>
/// <param name="randomSource">The source of salts and decoy positions.</param>
/// <param name="optionsAccessor">The accessor of the limits.</param>
/// <param name="algorithmCollectionProvider">
/// The provider of the registered algorithms, which tag each issuance's telemetry.
/// </param>
/// <param name="metrics">The <see cref="SdJwtMetrics"/> that record each issuance's duration and span.</param>
// See ADR-1405.
internal class DefaultSdJwtIssuer(
    IJoseSerializer joseSerializer,
    ISdJwtDigestAlgorithmCatalog digestAlgorithmCatalog,
    ISecretKeyTypeCatalog secretKeyTypeCatalog,
    IJsonWebKeyProjectionCatalog jsonWebKeyProjectionCatalog,
    ISdJwtRandomSource randomSource,
    IOptions<SdJwtOptions> optionsAccessor,
    IAlgorithmCollectionProvider algorithmCollectionProvider,
    SdJwtMetrics metrics
) : ISdJwtIssuer
{
    private const string RootPath = "";

    private IJoseSerializer JoseSerializer { get; } = joseSerializer;
    private ISdJwtDigestAlgorithmCatalog DigestAlgorithmCatalog { get; } = digestAlgorithmCatalog;
    private ISecretKeyTypeCatalog SecretKeyTypeCatalog { get; } = secretKeyTypeCatalog;
    private IJsonWebKeyProjectionCatalog JsonWebKeyProjectionCatalog { get; } =
        jsonWebKeyProjectionCatalog;
    private ISdJwtRandomSource RandomSource { get; } = randomSource;
    private SdJwtOptions Options { get; } = optionsAccessor.Value;

    /// <summary>
    /// Gets the provider of the registered algorithms.
    /// </summary>
    private IAlgorithmCollectionProvider AlgorithmCollectionProvider { get; } =
        algorithmCollectionProvider;

    /// <summary>
    /// Gets the metrics that record each issuance's duration and span.
    /// </summary>
    private SdJwtMetrics Metrics { get; } = metrics;

    /// <inheritdoc />
    public ValueTask<SelectiveDisclosureJwt> IssueAsync(
        SdJwtIssuanceOptions options,
        CancellationToken cancellationToken
    )
    {
        // One check, and no extra state machine when nothing listens (ADR-1639).
        if (!Metrics.Issue.IsEnabled)
            return IssueSdJwtAsync(options, cancellationToken);

        return IssueMeasuredAsync(options, cancellationToken);
    }

    /// <summary>
    /// Issues an SD-JWT and records the issuance's duration and span. The span starts inside this asynchronous method,
    /// so the caller's current activity is the same before and after the call.
    /// </summary>
    /// <param name="options">The options of the issuance.</param>
    /// <param name="cancellationToken">The token to cancel the issuance.</param>
    /// <returns>The issued SD-JWT.</returns>
    private async ValueTask<SelectiveDisclosureJwt> IssueMeasuredAsync(
        SdJwtIssuanceOptions options,
        CancellationToken cancellationToken
    )
    {
        var algorithm = GetAlgorithmTag(options);
        var measurement = Metrics.Issue.Start(algorithm);
        SelectiveDisclosureJwt sdJwt;
        try
        {
            sdJwt = await IssueSdJwtAsync(options, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            var failureCode = SdJwtMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, cancellationToken);
            throw;
        }

        measurement.RecordSuccess();
        return sdJwt;
    }

    /// <summary>
    /// Gets the attribute value for the algorithm of an issuance's issuer-signed JWT: the signing credentials'
    /// signature algorithm.
    /// </summary>
    /// <param name="options">The options of the issuance, or <see langword="null"/>, which the issuance itself
    /// reports.</param>
    /// <returns>The registered algorithm's code, or <see cref="SdJwtMetrics.Other"/>.</returns>
    private string GetAlgorithmTag(SdJwtIssuanceOptions? options)
    {
        var code = options?.SigningCredentials?.SignatureAlgorithm.Code;
        var algorithms = AlgorithmCollectionProvider.Collection;
        return SdJwtMetrics.GetAlgorithmTag(algorithms, code);
    }

    /// <summary>
    /// Issues an SD-JWT: makes each disclosable claim a disclosure, binds the holder key and signs the issuer-signed
    /// JWT.
    /// </summary>
    /// <param name="options">The options of the issuance.</param>
    /// <param name="cancellationToken">The token to cancel the issuance.</param>
    /// <returns>The issued SD-JWT.</returns>
    private async ValueTask<SelectiveDisclosureJwt> IssueSdJwtAsync(
        SdJwtIssuanceOptions options,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(options);

        var signingCredentials = options.SigningCredentials;
        if (signingCredentials.SecretKey is not AsymmetricSecretKey)
            throw new ArgumentException(
                "The issuer-signed JWT must be signed with an asymmetric key.",
                nameof(options)
            );

        if (!DigestAlgorithmCatalog.TryGet(options.DigestAlgorithm, out var algorithm))
            throw new ArgumentException(
                $"The digest algorithm '{options.DigestAlgorithm}' is not registered.",
                nameof(options)
            );

        if (options.DecoyDigestCount < 0)
            throw new ArgumentException(
                "The decoy digest count must not be negative.",
                nameof(options)
            );

        var disclosablePaths = ReadDisclosablePaths(options);
        var claims = ReadClaims(options);

        var holderKey = options.HolderKey;
        if (holderKey is not null)
        {
            EnsurePublicHolderKey(options, holderKey);

            if (claims.ContainsKey(JoseClaimNames.Payload.Cnf))
                throw new ArgumentException(
                    "The claims must not carry 'cnf' when a holder key is given.",
                    nameof(options)
                );
        }

        var statusListReference = options.StatusListReference;
        if (statusListReference is not null && claims.ContainsKey(JoseClaimNames.Payload.Status))
            throw new ArgumentException(
                "The status claim is set from StatusListReference or from Claims, not both.",
                nameof(options)
            );

        var walk = new IssuanceWalk(
            algorithm,
            RandomSource,
            disclosablePaths,
            options.DecoyDigestCount
        );
        walk.ProcessObject(claims, RootPath);

        if (disclosablePaths.Count > 0)
        {
            var firstPath = disclosablePaths.First();
            throw new ArgumentException(
                $"The disclosable path '{firstPath}' names no claim.",
                nameof(options)
            );
        }

        if (walk.WroteDigests)
            claims[JoseClaimNames.Payload.SdAlg] = algorithm.Name;

        if (holderKey is not null)
        {
            var holderElement = holderKey.AsElement();
            claims[JoseClaimNames.Payload.Cnf] = new JsonObject
            {
                [JoseClaimNames.Header.Jwk] = JsonObject.Create(holderElement),
            };
        }

        if (statusListReference is not null)
            claims[JoseClaimNames.Payload.Status] = CreateStatusClaim(statusListReference);

        var protectedHeaders = options.IncludeCertificateChain
            ? CreateCertificateChainHeader(signingCredentials.SecretKey, nameof(options))
            : null;
        var signature = new JoseSignatureOptions(signingCredentials)
        {
            TokenType = options.Profile?.TokenType ?? JoseTokenTypes.Jwt,
            ProtectedHeaders = protectedHeaders,
        };
        var signingOptions = new JoseSigningOptions(signature);
        var encoder = JoseSerializer.CreateEncoder(signingOptions);
        var issuerSignedJwt = await encoder
            .EncodeAsync<JsonNode>(claims, cancellationToken)
            .ConfigureAwait(false);

        return new SelectiveDisclosureJwt(issuerSignedJwt, walk.Disclosures, keyBindingJwt: null);
    }

    /// <summary>
    /// Creates the value of the <c>status</c> claim for a reference to a status list.
    /// </summary>
    /// <param name="reference">The reference to the credential's status in a Token Status List.</param>
    /// <returns>The claim's value: an object whose <c>status_list</c> member holds the <c>idx</c> and the <c>uri</c>.
    /// </returns>
    // The shape is draft-ietf-oauth-status-list-21 §6.2's, which the JWT encoder writes too.
    private static JsonObject CreateStatusClaim(StatusListReference reference) =>
        new()
        {
            [StatusListMemberNames.StatusList] = new JsonObject
            {
                [StatusListMemberNames.Idx] = reference.Index,
                [StatusListMemberNames.Uri] = reference.Uri,
            },
        };

    /// <summary>
    /// Creates the <c>x5c</c> header parameter of the issuer-signed JWT from the signing key's certificates.
    /// </summary>
    /// <param name="secretKey">The signing key, which must carry its certificate.</param>
    /// <param name="paramName">The name of the argument that carries the options.</param>
    /// <returns>The header parameters: <c>x5c</c> as an array of base64 DER certificates.</returns>
    /// <exception cref="ArgumentException">The key carries no certificate.</exception>
    private static Dictionary<string, object> CreateCertificateChainHeader(
        SecretKey secretKey,
        string paramName
    )
    {
        if (
            secretKey
            is not AsymmetricSecretKey { CertificateRawData: { } certificate } asymmetricKey
        )
            throw new ArgumentException(
                "The certificate chain needs a signing key that carries its certificate.",
                paramName
            );

        // The end-entity certificate comes first, then the certificates of its issuers, each as base64 DER
        // (RFC 7515 §4.1.6). See ADR-1652 decision 3.
        var issuerCertificates = asymmetricKey.IssuerCertificatesRawData;
        var chain = new string[1 + issuerCertificates.Count];
        chain[0] = BinaryTextEncoding.EncodeToString(certificate.Span, BinaryTextFormat.Base64);
        for (var index = 0; index < issuerCertificates.Count; index++)
        {
            var issuerCertificate = issuerCertificates[index];
            chain[index + 1] = BinaryTextEncoding.EncodeToString(
                issuerCertificate.Span,
                BinaryTextFormat.Base64
            );
        }

        return new Dictionary<string, object>(StringComparer.Ordinal)
        {
            [JoseClaimNames.Header.X5c] = chain,
        };
    }

    // The key type's own private members count too, not only the standard private names, so the key is read under
    // its registered projection; a key of an unregistered or symmetric type binds no presentation.
    private void EnsurePublicHolderKey(SdJwtIssuanceOptions options, JsonWebKey holderKey)
    {
        if (
            !JsonWebKeyProjectionCatalog.TryGetByJwkKeyType(holderKey.KeyType, out var projection)
            || !SecretKeyTypeCatalog.TryGet(projection.KeyType, out var descriptor)
        )
            throw new ArgumentException(
                $"The holder key type '{holderKey.KeyType}' is not registered.",
                nameof(options)
            );

        if (!descriptor.IsAsymmetric)
            throw new ArgumentException("The holder key must be asymmetric.", nameof(options));

        var holderElement = holderKey.AsElement();
        if (JsonWebKey.ContainsPrivateKeyMaterial(holderElement, projection.JwkKeyType))
            throw new ArgumentException(
                "The holder key must carry only public members.",
                nameof(options)
            );
    }

    private HashSet<string> ReadDisclosablePaths(SdJwtIssuanceOptions options)
    {
        var paths = options.DisclosablePaths;
        if (paths.Count > Options.MaxDisclosureCount)
            throw new ArgumentException(
                $"The SD-JWT would carry {paths.Count} disclosures, more than the limit of {Options.MaxDisclosureCount}.",
                nameof(options)
            );

        var disclosablePaths = new HashSet<string>(paths.Count, StringComparer.Ordinal);
        var profile = options.Profile;
        foreach (var path in paths)
        {
            if (path is null || !JsonPointer.IsWellFormed(path))
                throw new ArgumentException(
                    $"The disclosable path '{path}' is not a JSON Pointer to a member or element.",
                    nameof(options)
                );

            if (!disclosablePaths.Add(path))
                throw new ArgumentException(
                    $"The disclosable path '{path}' is listed more than once.",
                    nameof(options)
                );

            var claimName = JsonPointer.GetFirstToken(path);
            if (SdJwtClaimRules.IsProtected(claimName, profile))
            {
                var protectedDescription = SdJwtClaimRules.DescribeProtected(claimName, profile);
                throw new ArgumentException(
                    $"The disclosable path '{path}' names a protected claim. {protectedDescription}",
                    nameof(options)
                );
            }

            if (
                options.StatusListReference is not null
                && string.Equals(claimName, JoseClaimNames.Payload.Status, StringComparison.Ordinal)
            )
                throw new ArgumentException(
                    $"The disclosable path '{path}' names the status claim, which StatusListReference writes to the issuer-signed payload.",
                    nameof(options)
                );
        }

        return disclosablePaths;
    }

    private JsonObject ReadClaims(SdJwtIssuanceOptions options)
    {
        var element = options.Claims;
        if (element.ValueKind != JsonValueKind.Object)
            throw new ArgumentException("The claims must be a JSON object.", nameof(options));

        JsonObject claims;
        try
        {
            claims = JsonObject.Create(element)
                ?? throw new ArgumentException(
                    "The claims must be a JSON object.",
                    nameof(options)
                );
            ValidateShape(claims, depth: 0, nameof(options));
        }
        catch (ArgumentException exception)
            when (!string.Equals(exception.ParamName, nameof(options), StringComparison.Ordinal))
        {
            throw new ArgumentException(
                "The claims repeat a member name.",
                nameof(options),
                exception
            );
        }

        if (options.Profile is { } profile)
        {
            foreach (var requiredClaim in profile.RequiredClaims)
            {
                if (
                    !element.TryGetPropertyValue<string>(requiredClaim, out var value)
                    || string.IsNullOrEmpty(value)
                )
                    throw new ArgumentException(
                        $"The '{profile.Name}' profile requires the '{requiredClaim}' claim as a non-empty string.",
                        nameof(options)
                    );
            }

            // The issuer refuses the types the verifier would refuse, so every credential it makes verifies. See
            // ADR-1653 decisions 2 and 3.
            if (SdJwtVcClaims.IsCredentialProfile(profile))
                EnsureCredentialType(element, nameof(options));
        }

        return claims;
    }

    /// <summary>
    /// Refuses the claims that type an SD-JWT VC when the verifier would refuse them.
    /// </summary>
    /// <param name="element">The claims, whose <c>vct</c> the profile has required.</param>
    /// <param name="paramName">The name of the argument that carries the options.</param>
    /// <exception cref="ArgumentException">The <c>aka_vcts</c> or the <c>vct#integrity</c> claim is malformed.
    /// </exception>
    private static void EnsureCredentialType(JsonElement element, string paramName)
    {
        var credentialType = element.GetProperty(JoseClaimNames.Payload.Vct).GetString()
            ?? string.Empty;
        if (!SdJwtVcClaims.TryReadAliases(element, credentialType, out _))
            throw new ArgumentException(SdJwtVcClaims.InvalidAliasesMessage, paramName);

        if (!SdJwtVcClaims.TryReadIntegrity(element, out _))
            throw new ArgumentException(SdJwtVcClaims.InvalidIntegrityMessage, paramName);
    }

    // A reserved member name at any depth is refused, and so are claims that nest deeper than the limit the payload
    // processor enforces on the resolved claims, counted the same way: the root object is at depth zero and each
    // nested object or array one deeper.
    private void ValidateShape(JsonNode? node, int depth, string paramName)
    {
        switch (node)
        {
            case JsonObject obj:
                EnsureDepth(depth, paramName);
                foreach (var member in obj)
                {
                    if (SdJwtClaimRules.IsReserved(member.Key))
                        throw new ArgumentException(
                            $"The claims must not use the reserved name '{member.Key}'.",
                            paramName
                        );

                    ValidateShape(member.Value, depth + 1, paramName);
                }
                break;

            case JsonArray array:
                EnsureDepth(depth, paramName);
                foreach (var element in array)
                    ValidateShape(element, depth + 1, paramName);
                break;
        }
    }

    private void EnsureDepth(int depth, string paramName)
    {
        if (depth > Options.MaxNestingDepth)
            throw new ArgumentException(
                $"The claims nest deeper than the limit of {Options.MaxNestingDepth}.",
                paramName
            );
    }
}
