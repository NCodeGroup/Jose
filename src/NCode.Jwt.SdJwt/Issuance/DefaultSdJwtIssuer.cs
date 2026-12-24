// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Options;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Json;
using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Jwt.SdJwt.Digests;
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
        SdJwtIssuanceParameters parameters,
        CancellationToken cancellationToken
    )
    {
        // One check, and no extra state machine when nothing listens (ADR-1639).
        if (!Metrics.Issue.IsEnabled)
            return IssueSdJwtAsync(parameters, cancellationToken);

        return IssueMeasuredAsync(parameters, cancellationToken);
    }

    /// <summary>
    /// Issues an SD-JWT and records the issuance's duration and span. The span starts inside this asynchronous method,
    /// so the caller's current activity is the same before and after the call.
    /// </summary>
    /// <param name="parameters">The parameters of the issuance.</param>
    /// <param name="cancellationToken">The token to cancel the issuance.</param>
    /// <returns>The issued SD-JWT.</returns>
    private async ValueTask<SelectiveDisclosureJwt> IssueMeasuredAsync(
        SdJwtIssuanceParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var algorithm = GetAlgorithmTag(parameters);
        var measurement = Metrics.Issue.Start(algorithm);
        SelectiveDisclosureJwt sdJwt;
        try
        {
            sdJwt = await IssueSdJwtAsync(parameters, cancellationToken).ConfigureAwait(false);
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
    /// <param name="parameters">The parameters of the issuance, or <see langword="null"/>, which the issuance itself
    /// reports.</param>
    /// <returns>The registered algorithm's name, or <see cref="SdJwtMetrics.Other"/>.</returns>
    private string GetAlgorithmTag(SdJwtIssuanceParameters? parameters)
    {
        var algorithmName = parameters?.SigningCredentials?.SignatureAlgorithm.Name;
        var algorithms = AlgorithmCollectionProvider.Collection;
        return SdJwtMetrics.GetAlgorithmTag(algorithms, algorithmName);
    }

    /// <summary>
    /// Issues an SD-JWT: makes each disclosable claim a disclosure, binds the holder key and signs the issuer-signed
    /// JWT.
    /// </summary>
    /// <param name="parameters">The parameters of the issuance.</param>
    /// <param name="cancellationToken">The token to cancel the issuance.</param>
    /// <returns>The issued SD-JWT.</returns>
    private async ValueTask<SelectiveDisclosureJwt> IssueSdJwtAsync(
        SdJwtIssuanceParameters parameters,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(parameters);

        var signingCredentials = parameters.SigningCredentials;
        if (signingCredentials.SecretKey is not AsymmetricSecretKey)
            throw new ArgumentException(
                "The issuer-signed JWT must be signed with an asymmetric key.",
                nameof(parameters)
            );

        if (
            parameters.IncludeCertificateChain
            && signingCredentials.SecretKey
                is not AsymmetricSecretKey { CertificateRawData: not null }
        )
            throw new ArgumentException(
                "The certificate chain needs a signing key that carries its certificate.",
                nameof(parameters)
            );

        if (!DigestAlgorithmCatalog.TryGet(parameters.DigestAlgorithm, out var algorithm))
            throw new ArgumentException(
                $"The digest algorithm '{parameters.DigestAlgorithm}' is not registered.",
                nameof(parameters)
            );

        if (parameters.DecoyDigestCount < 0)
            throw new ArgumentException(
                "The decoy digest count must not be negative.",
                nameof(parameters)
            );

        var disclosablePaths = ReadDisclosablePaths(parameters);
        var claims = ReadClaims(parameters);

        var holderKey = parameters.HolderKey;
        if (holderKey is not null)
        {
            EnsurePublicHolderKey(parameters, holderKey);

            if (claims.ContainsKey(JoseClaimNames.Payload.Cnf))
                throw new ArgumentException(
                    "The claims must not carry 'cnf' when a holder key is given.",
                    nameof(parameters)
                );
        }

        var statusListReference = parameters.StatusListReference;
        if (statusListReference is not null && claims.ContainsKey(JoseClaimNames.Payload.Status))
            throw new ArgumentException(
                "The status claim is set from StatusListReference or from Claims, not both.",
                nameof(parameters)
            );

        var walk = new IssuanceWalk(
            algorithm,
            RandomSource,
            disclosablePaths,
            parameters.DecoyDigestCount
        );
        walk.ProcessObject(claims, RootPath);

        // The walk removes each path it discloses, so a path that is left names no claim, and the first one left is
        // reported. The copy into an array runs only on this failure.
        if (disclosablePaths.Count > 0)
        {
            string[] unmatchedPaths = [.. disclosablePaths];
            var firstPath = unmatchedPaths[0];
            throw new ArgumentException(
                $"The disclosable path '{firstPath}' names no claim.",
                nameof(parameters)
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
            claims[JoseClaimNames.Payload.Status] = statusListReference.ToStatusClaim();

        // The JOSE serializer writes x5c from the signing key's certificates (ADR-1681).
        var signature = new JoseSignatureParameters(signingCredentials)
        {
            TokenType = parameters.Profile?.TokenType ?? JoseTokenTypes.Jwt,
            IncludeCertificateChain = parameters.IncludeCertificateChain,
        };
        var signingParameters = new JoseSigningParameters(signature);
        var encoder = JoseSerializer.CreateEncoder(signingParameters);
        var issuerSignedJwt = await encoder
            .EncodeAsync<JsonNode>(claims, cancellationToken)
            .ConfigureAwait(false);

        return new SelectiveDisclosureJwt(issuerSignedJwt, walk.Disclosures, keyBindingJwt: null);
    }

    // The key is imported under its registered projection, so the key type's own private members count too, not only
    // the standard private names; a key of an unregistered or symmetric type, or one that is not a valid public key,
    // binds no presentation.
    private void EnsurePublicHolderKey(SdJwtIssuanceParameters parameters, JsonWebKey holderKey)
    {
        var holderElement = holderKey.AsElement();
        var keyMetadata = new KeyMetadata();
        var result = JsonWebKeyProjectionCatalog.ImportPublicKey(
            SecretKeyTypeCatalog,
            holderElement,
            keyMetadata
        );
        if (result.IsValid)
            return;

        var message = result.FailureCode switch
        {
            JsonWebKeyImportFailureCodes.UnsupportedKeyType =>
                $"The holder key type '{holderKey.KeyType}' is not registered.",
            JsonWebKeyImportFailureCodes.SymmetricKeyType => "The holder key must be asymmetric.",
            JsonWebKeyImportFailureCodes.PrivateKeyMaterial =>
                "The holder key must carry only public members.",
            _ => "The holder key is not a valid public key.",
        };
        throw new ArgumentException(message, nameof(parameters));
    }

    private HashSet<string> ReadDisclosablePaths(SdJwtIssuanceParameters parameters)
    {
        var paths = parameters.DisclosablePaths;
        if (paths.Count > Options.MaxDisclosureCount)
            throw new ArgumentException(
                $"The SD-JWT would carry {paths.Count} disclosures, more than the limit of {Options.MaxDisclosureCount}.",
                nameof(parameters)
            );

        var disclosablePaths = new HashSet<string>(paths.Count, StringComparer.Ordinal);
        var profile = parameters.Profile;
        foreach (var path in paths)
        {
            if (path is null || !JsonPointer.IsWellFormed(path))
                throw new ArgumentException(
                    $"The disclosable path '{path}' is not a JSON Pointer to a member or element.",
                    nameof(parameters)
                );

            if (!disclosablePaths.Add(path))
                throw new ArgumentException(
                    $"The disclosable path '{path}' is listed more than once.",
                    nameof(parameters)
                );

            var claimName = JsonPointer.GetFirstToken(path);
            if (SdJwtClaimRules.IsProtected(claimName, profile))
            {
                var protectedDescription = SdJwtClaimRules.DescribeProtected(claimName, profile);
                throw new ArgumentException(
                    $"The disclosable path '{path}' names a protected claim. {protectedDescription}",
                    nameof(parameters)
                );
            }

            if (
                parameters.StatusListReference is not null
                && string.Equals(claimName, JoseClaimNames.Payload.Status, StringComparison.Ordinal)
            )
                throw new ArgumentException(
                    $"The disclosable path '{path}' names the status claim, which StatusListReference writes to the issuer-signed payload.",
                    nameof(parameters)
                );
        }

        return disclosablePaths;
    }

    private JsonObject ReadClaims(SdJwtIssuanceParameters parameters)
    {
        var element = parameters.Claims;
        if (element.ValueKind != JsonValueKind.Object)
            throw new ArgumentException("The claims must be a JSON object.", nameof(parameters));

        JsonObject claims;
        try
        {
            claims = JsonObject.Create(element)
                ?? throw new ArgumentException(
                    "The claims must be a JSON object.",
                    nameof(parameters)
                );
            ValidateShape(claims, depth: 0, nameof(parameters));
        }
        catch (ArgumentException exception)
            when (!string.Equals(exception.ParamName, nameof(parameters), StringComparison.Ordinal))
        {
            throw new ArgumentException(
                "The claims repeat a member name.",
                nameof(parameters),
                exception
            );
        }

        if (parameters.Profile is { } profile)
        {
            foreach (var requiredClaim in profile.RequiredClaims)
            {
                if (
                    !element.TryGetPropertyValue<string>(requiredClaim, out var value)
                    || string.IsNullOrEmpty(value)
                )
                    throw new ArgumentException(
                        $"The '{profile.Name}' profile requires the '{requiredClaim}' claim as a non-empty string.",
                        nameof(parameters)
                    );
            }

            // The issuer refuses the types the verifier would refuse, so every credential it makes verifies. See
            // ADR-1653 decisions 2 and 3.
            if (SdJwtVcClaims.IsCredentialProfile(profile))
                EnsureCredentialType(element, nameof(parameters));
        }

        return claims;
    }

    /// <summary>
    /// Refuses the claims that type an SD-JWT VC when the verifier would refuse them.
    /// </summary>
    /// <param name="element">The claims, whose <c>vct</c> the profile has required.</param>
    /// <param name="paramName">The name of the argument that carries the parameters.</param>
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
