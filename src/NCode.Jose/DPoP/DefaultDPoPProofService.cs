// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Unicode;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Jose.Json;
using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.DPoP;

/// <summary>
/// Provides the default implementation of the <see cref="IDPoPProofService"/> abstraction (RFC 9449 §4). The proof's
/// embedded public <c>jwk</c> is read by its key type's JSON Web Key projection and imported through the registered
/// secret key types and its signature is verified by the registered JOSE signature algorithms, so every asymmetric
/// key type and algorithm the JOSE stack supports is available to DPoP without a parallel cryptographic code path.
/// </summary>
internal class DefaultDPoPProofService(
    TimeProvider timeProvider,
    IJoseSerializer joseSerializer,
    IAlgorithmCollectionProvider algorithmCollectionProvider,
    ISecretKeyTypeCatalog secretKeyTypeCatalog,
    IJsonWebKeyProjectionCatalog jsonWebKeyProjectionCatalog
) : IDPoPProofService
{
    private const int JtiSizeBytes = 16;
    private const int JwsSegmentCount = 3;
    private const string InvalidJwkError =
        "The DPoP proof 'jwk' header is not a valid JSON Web Key.";

    /// <summary>
    /// The reason a proof whose <c>htu</c> claim is not the request's target URI is refused.
    /// </summary>
    private const string HtuMismatchError =
        "The DPoP proof 'htu' claim does not match the request URI.";

    /// <summary>
    /// The parts of a URI that make its target URI: its scheme, host, port and path.
    /// </summary>
    private const UriComponents TargetUriComponents =
        UriComponents.SchemeAndServer | UriComponents.Path;

    /// <summary>
    /// The userinfo of a URI with its <c>@</c> delimiter, so that an empty userinfo still shows.
    /// </summary>
    private const UriComponents UserInfoComponents =
        UriComponents.UserInfo | UriComponents.KeepDelimiter;

    private TimeProvider TimeProvider { get; } = timeProvider;
    private IJoseSerializer JoseSerializer { get; } = joseSerializer;
    private IAlgorithmCollectionProvider AlgorithmCollectionProvider { get; } =
        algorithmCollectionProvider;
    private ISecretKeyTypeCatalog SecretKeyTypeCatalog { get; } = secretKeyTypeCatalog;
    private IJsonWebKeyProjectionCatalog JsonWebKeyProjectionCatalog { get; } =
        jsonWebKeyProjectionCatalog;

    /// <inheritdoc />
    public async ValueTask<string> CreateProofAsync(
        DPoPProofCreationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var signingCredentials = parameters.SigningCredentials;
        var secretKey = signingCredentials.SecretKey;
        if (secretKey is not AsymmetricSecretKey)
        {
            throw new ArgumentException(
                "A DPoP proof must be signed with an asymmetric key.",
                nameof(parameters)
            );
        }

        if (
            !JsonWebKeyProjectionCatalog.TryGet(secretKey.KeyType, out var projection)
            || projection.ExportPublicKey(secretKey) is not { } publicJwk
        )
        {
            throw new ArgumentException(
                "The DPoP signing key's public key cannot be exported as a JSON Web Key.",
                nameof(parameters)
            );
        }

        if (!TryGetTargetUri(parameters.HttpUri, out var htu, out _))
        {
            throw new ArgumentException(
                "The DPoP proof's HTTP URI must be an absolute HTTP or HTTPS URI.",
                nameof(parameters)
            );
        }

        var payload = new Dictionary<string, object>
        {
            [JoseClaimNames.Payload.Htm] = parameters.HttpMethod,
            [JoseClaimNames.Payload.Htu] = htu,
            [JoseClaimNames.Payload.Jti] = CreateJti(),
            [JoseClaimNames.Payload.Iat] = TimeProvider.GetUtcNow().ToUnixTimeSeconds(),
        };

        if (!string.IsNullOrEmpty(parameters.AccessToken))
            payload[JoseClaimNames.Payload.Ath] = ComputeAccessTokenHash(parameters.AccessToken);

        if (!string.IsNullOrEmpty(parameters.Nonce))
            payload[JoseClaimNames.Payload.Nonce] = parameters.Nonce;

        // The proof carries its public key in the 'jwk' header instead of a 'kid' (RFC 9449 §4.2).
        var jwkElement = publicJwk.AsElement();
        var signature = new JoseSignatureParameters(signingCredentials)
        {
            TokenType = JoseTokenTypes.DPoPJwt,
            AddKeyIdHeader = false,
            ProtectedHeaders = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                [JoseClaimNames.Header.Jwk] = jwkElement,
            },
        };

        var signingParameters = new JoseSigningParameters(signature);
        var encoder = JoseSerializer.CreateEncoder(signingParameters);
        return await encoder.EncodeAsync(payload, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public DPoPProofValidationResult ValidateProof(
        string proofJwt,
        DPoPProofValidationParameters parameters
    )
    {
        ArgumentNullException.ThrowIfNull(proofJwt);
        ArgumentNullException.ThrowIfNull(parameters);
        DPoPProofLifetime.ThrowIfNegative(parameters, nameof(parameters));

        return TryValidateProof(proofJwt, parameters, out var proof, out var error)
            ? DPoPProofValidationResult.Success(proof)
            : DPoPProofValidationResult.Fail(DPoPValidationFailureCodes.InvalidProof, error);
    }

    /// <summary>
    /// Runs every check of a DPoP proof that a single proof can prove on its own.
    /// </summary>
    /// <param name="proofJwt">The compact proof.</param>
    /// <param name="parameters">The request and policy the proof is validated against.</param>
    /// <param name="proof">When this method returns <see langword="true"/>, the validated proof.</param>
    /// <param name="error">When this method returns <see langword="false"/>, the reason of the first check that
    /// failed.</param>
    /// <returns><see langword="true"/> when the proof passes every check; otherwise <see langword="false"/>.</returns>
    private bool TryValidateProof(
        string proofJwt,
        DPoPProofValidationParameters parameters,
        [NotNullWhen(true)] out DPoPProof? proof,
        [NotNullWhen(false)] out string? error
    )
    {
        proof = null;

        // A DPoP proof is a compact JWS: header.payload.signature (RFC 9449 §4.2); the spare slot catches extra segments.
        var proofSpan = proofJwt.AsSpan();
        Span<Range> ranges = stackalloc Range[JwsSegmentCount + 1];
        var segmentCount = proofSpan.Split(ranges, '.');
        if (segmentCount != JwsSegmentCount)
        {
            error = "The DPoP proof is not a well-formed compact JWS.";
            return false;
        }

        var encodedHeader = proofSpan[ranges[0]];
        var encodedPayload = proofSpan[ranges[1]];
        var encodedSigningInput = proofSpan[..ranges[1].End];
        var encodedSignature = proofSpan[ranges[2]];

        if (
            !TryDecodeObject(encodedHeader, out var header)
            || !TryDecodeObject(encodedPayload, out var payload)
        )
        {
            error = "The DPoP proof header or payload could not be decoded.";
            return false;
        }

        // typ MUST be "dpop+jwt" (RFC 9449 §4.3).
        if (
            !header.TryGetPropertyValue<string>(JoseClaimNames.Header.Typ, out var typ)
            || !string.Equals(typ, JoseTokenTypes.DPoPJwt, StringComparison.Ordinal)
        )
        {
            error = "The DPoP proof 'typ' header must be 'dpop+jwt'.";
            return false;
        }

        // No JWS extension is understood here, so a proof that marks any header as critical is rejected (RFC 7515
        // §4.1.11).
        if (header.TryGetProperty(JoseClaimNames.Header.Crit, out _))
        {
            error = "The DPoP proof 'crit' header is not supported.";
            return false;
        }

        // alg MUST be an asymmetric signature algorithm the caller accepts; never 'none' or a MAC (RFC 9449 §4.3).
        if (
            !header.TryGetPropertyValue<string>(JoseClaimNames.Header.Alg, out var alg)
            || string.IsNullOrEmpty(alg)
        )
        {
            error = "The DPoP proof is missing the 'alg' header.";
            return false;
        }

        // The DPoP scheme's options are checked by the same rule when the host starts. See ADR-1661 decision 3.
        var algorithms = AlgorithmCollectionProvider.Collection;
        if (
            !IsAllowed(parameters.AllowedAlgorithms, alg)
            || !algorithms.TryGetAsymmetricSignatureAlgorithm(alg, out var signatureAlgorithm)
        )
        {
            error = $"The DPoP proof 'alg' header '{alg}' is not supported.";
            return false;
        }

        if (!TryImportPublicKey(header, out var jwk, out var secretKey, out error))
            return false;

        var secretKeyType = secretKey.GetType();
        if (!signatureAlgorithm.TryGetKeyType(secretKeyType, out _))
        {
            error = $"The DPoP proof 'alg' header '{alg}' does not match the 'jwk' key type.";
            return false;
        }

        if (!signatureAlgorithm.IsKeyCompatible(secretKey))
        {
            error =
                $"The DPoP proof 'jwk' key size or curve is not supported by the '{alg}' algorithm.";
            return false;
        }

        if (
            !TryVerifySignature(
                signatureAlgorithm,
                secretKey,
                encodedSigningInput,
                encodedSignature,
                out error
            )
        )
            return false;

        // RFC 7638: the thumbprint is computed over the key type's required members in canonical form.
        string jwkThumbprint;
        try
        {
            jwkThumbprint = jwk.ComputeThumbprint();
        }
        catch (Exception exception)
            when (exception is NotSupportedException or InvalidOperationException)
        {
            error = "The DPoP proof 'jwk' is missing members required to compute its thumbprint.";
            return false;
        }

        if (!TryValidateClaims(payload, parameters, out var jti, out var issuedAt, out error))
            return false;

        payload.TryGetPropertyValue<string>(JoseClaimNames.Payload.Nonce, out var nonce);

        proof = new DPoPProof
        {
            Algorithm = alg,
            PublicKey = jwk,
            JwkThumbprint = jwkThumbprint,
            Jti = jti,
            IssuedAt = issuedAt,
            Nonce = string.IsNullOrEmpty(nonce) ? null : nonce,
        };
        return true;
    }

    private bool TryImportPublicKey(
        JsonElement header,
        [NotNullWhen(true)] out JsonWebKey? jwk,
        [NotNullWhen(true)] out SecretKey? secretKey,
        [NotNullWhen(false)] out string? error
    )
    {
        jwk = null;
        secretKey = null;

        // The embedded public JWK is the key the proof is signed with and an access token is bound to; it MUST NOT
        // carry any private key material (RFC 9449 §4.3).
        if (
            !header.TryGetProperty(JoseClaimNames.Header.Jwk, out var jwkElement)
            || jwkElement.ValueKind != JsonValueKind.Object
        )
        {
            error = "The DPoP proof is missing the 'jwk' header.";
            return false;
        }

        if (
            !jwkElement.TryGetPropertyValue<string>(
                JsonWebKeyParameterNames.KeyType,
                out var keyType
            )
            || keyType.Length == 0
        )
        {
            error = InvalidJwkError;
            return false;
        }

        if (
            !JsonWebKeyProjectionCatalog.TryGetByJwkKeyType(keyType, out var projection)
            || !SecretKeyTypeCatalog.TryGet(projection.KeyType, out var descriptor)
            || !descriptor.IsAsymmetric
        )
        {
            error = $"The DPoP proof 'jwk' key type '{keyType}' is not supported.";
            return false;
        }

        var jwkKeyType = projection.JwkKeyType;

        // The key type's own private members count too, not only the standard private names.
        if (JsonWebKey.ContainsPrivateKeyMaterial(jwkElement, jwkKeyType))
        {
            error = "The DPoP proof 'jwk' header must not contain private key material.";
            return false;
        }

        try
        {
            jwk = new JsonWebKey(jwkElement, jwkKeyType);
        }
        catch (ArgumentException)
        {
            error = InvalidJwkError;
            return false;
        }

        try
        {
            var importParameters = projection.ReadPublicKey(jwkElement);
            var keyMetadata = new KeyMetadata();
            secretKey = descriptor.ImportPublicKey(keyMetadata, importParameters);
        }
        catch (Exception exception)
            when (exception
                    is ArgumentException
                        or FormatException
                        or JsonException
                        or NotSupportedException
                        or CryptographicException
            )
        {
            jwk = null;
            error = "The DPoP proof 'jwk' header is not a valid public key.";
            return false;
        }

        error = null;
        return true;
    }

    private static bool TryVerifySignature(
        SignatureAlgorithm signatureAlgorithm,
        SecretKey secretKey,
        ReadOnlySpan<char> encodedSigningInput,
        ReadOnlySpan<char> encodedSignature,
        [NotNullWhen(false)] out string? error
    )
    {
        bool verified;
        try
        {
            using var signatureLease = Jose.JoseSerializer.DecodeBase64Url(
                encodedSignature,
                isSensitive: false,
                out var signature
            );
            using var signingInputLease = SecureEncoding.ASCII.RentBytes(
                encodedSigningInput,
                isSensitive: false,
                out Span<byte> signingInput
            );
            verified =
                signature.Length == signatureAlgorithm.GetSignatureSizeBytes(secretKey.KeySizeBits)
                && signatureAlgorithm.Verify(secretKey, signingInput, signature);
        }
        catch (Exception exception)
            when (exception is ArgumentException or JoseException or CryptographicException)
        {
            verified = false;
        }

        error = verified ? null : "The DPoP proof signature is invalid.";
        return verified;
    }

    /// <summary>
    /// Validates the claims of a proof against the request: its <c>htm</c>, its <c>htu</c>, its <c>ath</c> when the
    /// request carries an access token, its <c>jti</c> and its <c>iat</c>.
    /// </summary>
    /// <param name="payload">The decoded payload of the proof.</param>
    /// <param name="parameters">The request and policy the proof is validated against.</param>
    /// <param name="jti">When this method returns <see langword="true"/>, the proof's <c>jti</c>.</param>
    /// <param name="issuedAt">When this method returns <see langword="true"/>, the proof's <c>iat</c>.</param>
    /// <param name="error">When this method returns <see langword="false"/>, why the proof is refused.</param>
    /// <returns><see langword="true"/> when every claim is valid; otherwise, <see langword="false"/>.</returns>
    private bool TryValidateClaims(
        JsonElement payload,
        DPoPProofValidationParameters parameters,
        [NotNullWhen(true)] out string? jti,
        out DateTimeOffset issuedAt,
        [NotNullWhen(false)] out string? error
    )
    {
        jti = null;
        issuedAt = default;

        // htm MUST equal the request method (RFC 9449 §4.3).
        if (
            !payload.TryGetPropertyValue<string>(JoseClaimNames.Payload.Htm, out var htm)
            || !string.Equals(htm, parameters.HttpMethod, StringComparison.Ordinal)
        )
        {
            error = "The DPoP proof 'htm' claim does not match the request method.";
            return false;
        }

        // htu MUST equal the request's target URI, without its query and fragment (RFC 9449 §4.3).
        if (
            !payload.TryGetPropertyValue<string>(JoseClaimNames.Payload.Htu, out var htu)
            || !TryGetTargetUri(htu, out var proofUri, out var proofHasUserInfo)
        )
        {
            error = HtuMismatchError;
            return false;
        }

        // A sender never writes userinfo in a target URI (RFC 9110 §4.2.4), so a proof that does is refused. See
        // ADR-1661 decision 2.
        if (proofHasUserInfo)
        {
            error = "The DPoP proof 'htu' claim must not carry userinfo.";
            return false;
        }

        if (
            !TryGetTargetUri(parameters.HttpUri, out var requestUri, out _)
            || !string.Equals(proofUri, requestUri, StringComparison.Ordinal)
        )
        {
            error = HtuMismatchError;
            return false;
        }

        // ath, when the proof accompanies an access token at a protected resource, MUST equal the base64url SHA-256
        // hash of that access token (RFC 9449 §4.3, §7.1).
        if (!string.IsNullOrEmpty(parameters.AccessToken))
        {
            var isAthValid = false;
            if (
                Ascii.IsValid(parameters.AccessToken)
                && payload.TryGetPropertyValue<string>(JoseClaimNames.Payload.Ath, out var ath)
            )
            {
                var accessTokenHash = ComputeAccessTokenHash(parameters.AccessToken);
                isAthValid = string.Equals(ath, accessTokenHash, StringComparison.Ordinal);
            }

            if (!isAthValid)
            {
                error = "The DPoP proof 'ath' claim does not match the access token.";
                return false;
            }
        }

        // jti MUST be present so the caller can track the proof for replay (RFC 9449 §4.3, §11.1).
        if (
            !payload.TryGetPropertyValue<string>(JoseClaimNames.Payload.Jti, out jti)
            || string.IsNullOrEmpty(jti)
        )
        {
            jti = null;
            error = "The DPoP proof is missing the 'jti' claim.";
            return false;
        }

        // iat MUST be a valid NumericDate within the acceptable freshness window (RFC 9449 §4.3, §11.1).
        if (!payload.TryGetPropertyNumericDate(JoseClaimNames.Payload.Iat, out issuedAt))
        {
            jti = null;
            error = "The DPoP proof is missing a valid 'iat' claim.";
            return false;
        }

        // The proof's age is compared with the lifetime, so no lifetime overflows the time it would widen.
        var age = TimeProvider.GetUtcNow() - issuedAt;
        if (age.Duration() > parameters.Lifetime)
        {
            jti = null;
            error = "The DPoP proof 'iat' claim is outside the acceptable window.";
            return false;
        }

        error = null;
        return true;
    }

    /// <summary>
    /// Creates the <c>jti</c> of a proof.
    /// </summary>
    /// <returns>The base64url text, without padding, of <see cref="JtiSizeBytes"/> random bytes, which are not
    /// sensitive because the proof publishes them.</returns>
    private static string CreateJti()
    {
        using var owner = BufferFactory.RentRandom(
            JtiSizeBytes,
            isSensitive: false,
            out Span<byte> bytes
        );
        return BinaryTextEncoding.EncodeToString(bytes, BinaryTextFormat.Base64UrlStrict);
    }

    /// <summary>
    /// Tells whether the parameters allow a proof's <c>alg</c> header, compared ordinally.
    /// </summary>
    /// <param name="allowedAlgorithms">The <c>alg</c> values the parameters allow.</param>
    /// <param name="alg">The proof's <c>alg</c> header.</param>
    /// <returns><see langword="true"/> when <paramref name="allowedAlgorithms"/> holds <paramref name="alg"/>;
    /// otherwise, <see langword="false"/>.</returns>
    private static bool IsAllowed(IReadOnlyCollection<string> allowedAlgorithms, string alg)
    {
        if (allowedAlgorithms.Count == 0)
            return false;

        foreach (var allowed in allowedAlgorithms)
        {
            if (string.Equals(allowed, alg, StringComparison.Ordinal))
                return true;
        }

        return false;
    }

    private static string ComputeAccessTokenHash(string accessToken)
    {
        var accessTokenBytes = SecureEncoding.ASCII.GetBytes(accessToken);
        var hash = SHA256.HashData(accessTokenBytes);
        return BinaryTextEncoding.EncodeToString(hash, BinaryTextFormat.Base64UrlStrict);
    }

    /// <summary>
    /// Reads the target URI of an absolute HTTP or HTTPS URI: its scheme, host, port unless it is the scheme's default,
    /// and path, without its userinfo, query and fragment.
    /// </summary>
    /// <param name="value">The URI to read, or <see langword="null"/>.</param>
    /// <param name="targetUri">When this method returns <see langword="true"/>, the target URI.</param>
    /// <param name="hasUserInfo">When this method returns <see langword="true"/>, whether the URI carries userinfo, an
    /// empty one before an <c>@</c> included.</param>
    /// <returns><see langword="true"/> when the value is an absolute HTTP or HTTPS URI; otherwise,
    /// <see langword="false"/>.</returns>
    // RFC 9449 §4.2 and §4.3, and RFC 9110 §4.2.4 and §7.1. See ADR-1661 decisions 1 and 2.
    private static bool TryGetTargetUri(
        string? value,
        [NotNullWhen(true)] out string? targetUri,
        out bool hasUserInfo
    )
    {
        // On Unix a rooted path such as "/token" parses as an absolute file URI, so the scheme is checked too.
        if (
            !Uri.TryCreate(value, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
        )
        {
            targetUri = null;
            hasUserInfo = false;
            return false;
        }

        var userInfo = uri.GetComponents(UserInfoComponents, UriFormat.UriEscaped);
        hasUserInfo = userInfo.Length > 0;
        targetUri = uri.GetComponents(TargetUriComponents, UriFormat.UriEscaped);
        return true;
    }

    private static bool TryDecodeObject(ReadOnlySpan<char> encoded, out JsonElement element)
    {
        try
        {
            using var lease = Jose.JoseSerializer.DecodeBase64Url(
                encoded,
                isSensitive: false,
                out var utf8Json
            );
            // System.Text.Json checks a string's UTF-8 and its escapes only when the string is read, so a header or
            // payload that is not valid UTF-8, or that escapes an unpaired surrogate, is refused before it is parsed.
            if (!Utf8.IsValid(utf8Json) || JsonElements.HasUnpairedSurrogateEscape(utf8Json))
            {
                element = default;
                return false;
            }

            element = JsonElement.Parse(utf8Json);
            return element.ValueKind == JsonValueKind.Object;
        }
        catch (Exception exception) when (exception is JoseException or JsonException)
        {
            element = default;
            return false;
        }
    }
}
