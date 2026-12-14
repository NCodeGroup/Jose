// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt.StatusLists;
using NCode.Cwt.Validation;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.StatusLists;
using NCode.Jwt.Encoding;
using NCode.Jwt.Profiles;
using NCode.Jwt.Validation;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.AotSmoke;

/// <summary>
/// Builds a Token Status List, issues it as a JWT status list token signed with HS256, and validates two JWTs that
/// reference it under a token status check, one valid and one revoked; then issues and reads the CWT form signed with
/// ES256 (ADR-1647).
/// </summary>
internal static class StatusListRoundTrip
{
    private const string Issuer = "https://issuer.example";
    private const string Uri = "https://issuer.example/statuslists/1";

    /// <summary>
    /// Issues the status list tokens and checks the statuses of the referencing JWTs.
    /// </summary>
    /// <param name="services">The services that hold the JWT encoder and validator, the CWT status list token
    /// service, the key factory and the algorithms.</param>
    /// <param name="cancellationToken">The token that cancels the round trip.</param>
    /// <returns><see langword="true"/> when the JWT with index 0 validates, the one with index 1 fails with
    /// <c>token_revoked</c>, and the CWT form reads back a list whose status at index 1 is
    /// <see cref="TokenStatuses.Invalid"/>; otherwise, <see langword="false"/>.</returns>
    public static async ValueTask<bool> RunAsync(
        IServiceProvider services,
        CancellationToken cancellationToken
    )
    {
        return await RunJwtAsync(services, cancellationToken)
            && await RunCwtAsync(services, cancellationToken);
    }

    /// <summary>
    /// Runs the JWT form: the list token, and a valid and a revoked referencing token.
    /// </summary>
    /// <param name="services">The services that hold the JWT encoder and validator, the key factory and the
    /// algorithms.</param>
    /// <param name="cancellationToken">The token that cancels the round trip.</param>
    /// <returns>Whether the valid token validates and the revoked one fails with <c>token_revoked</c>.</returns>
    private static async ValueTask<bool> RunJwtAsync(
        IServiceProvider services,
        CancellationToken cancellationToken
    )
    {
        var encoder = services.GetRequiredService<IJwtEncoder>();
        var validator = services.GetRequiredService<IJwtValidator>();
        var keyFactory = services.GetRequiredService<ISecretKeyFactory>();
        var algorithms = services.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        if (!algorithms.TryGetSignatureAlgorithm("HS256", out var hs256))
            return false;

        var keyBytes = new byte[32];
        RandomNumberGenerator.Fill(keyBytes);
        var key = keyFactory.CreateSymmetric(new KeyMetadata { KeyId = "hmac-status" }, keyBytes);
        var credentials = new JoseSigningCredentials(key, hs256);
        var now = TimeProvider.System.GetUtcNow();

        var list = new TokenStatusList(1);
        list.Add(TokenStatuses.Valid);
        list.Add(TokenStatuses.Invalid);
        var builder = new StatusListTokenBuilder(
            credentials,
            Issuer,
            Uri,
            list,
            now,
            now.AddMinutes(5)
        );
        var listToken = await encoder.EncodeAsync(builder.Build(), cancellationToken);

        var resolver = new StoredTokenResolver(listToken);
        var listParameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
            .UseValidationKeys([key])
            .ValidateStatusListToken(Issuer);

        var validResult = await ValidateReferencingTokenAsync(
            services,
            credentials,
            key,
            resolver,
            listParameters,
            0,
            cancellationToken
        );
        var revokedResult = await ValidateReferencingTokenAsync(
            services,
            credentials,
            key,
            resolver,
            listParameters,
            1,
            cancellationToken
        );

        return validResult.IsValid
            && revokedResult.FailureCode == JwtValidationFailureCodes.TokenRevoked;
    }

    /// <summary>
    /// Issues a JWT that references the status list at an index and validates it under a token status check.
    /// </summary>
    /// <param name="services">The services that hold the JWT encoder and validator.</param>
    /// <param name="credentials">The credentials that sign the JWT.</param>
    /// <param name="key">The key that validates the JWT.</param>
    /// <param name="resolver">The resolver that answers the status list token.</param>
    /// <param name="listParameters">The validation parameters of the status list token.</param>
    /// <param name="index">The index of the JWT's status in the list.</param>
    /// <param name="cancellationToken">The token that cancels the round trip.</param>
    /// <returns>The result of validating the JWT.</returns>
    private static async ValueTask<JwtValidationResult> ValidateReferencingTokenAsync(
        IServiceProvider services,
        JoseSigningCredentials credentials,
        SecretKey key,
        IStatusListTokenResolver resolver,
        JwtValidationParameters listParameters,
        long index,
        CancellationToken cancellationToken
    )
    {
        var encoder = services.GetRequiredService<IJwtEncoder>();
        var validator = services.GetRequiredService<IJwtValidator>();
        var now = TimeProvider.System.GetUtcNow();

        var reference = new Dictionary<string, object>
        {
            [StatusListMemberNames.Idx] = index,
            [StatusListMemberNames.Uri] = Uri,
        };
        var status = new Dictionary<string, object>
        {
            [StatusListMemberNames.StatusList] = reference,
        };
        var claims = new Dictionary<string, object> { ["status"] = status };
        var token = await encoder.EncodeAsync(
            new JwtEncodingParameters
            {
                SigningCredentials = credentials,
                Issuer = Issuer,
                IssuedAt = now,
                Expires = now.AddMinutes(5),
                ExtraPayloadClaims = claims,
            },
            cancellationToken
        );

        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
            .UseValidationKeys([key])
            .ValidateTokenLifeTime()
            .ValidateTokenStatus(resolver, listParameters);
        return await validator.ValidateAsync(token, parameters, cancellationToken);
    }

    /// <summary>
    /// Runs the CWT form: issues the list token with ES256 and reads it back.
    /// </summary>
    /// <param name="services">The services that hold the CWT status list token service and the key factory.</param>
    /// <param name="cancellationToken">The token that cancels the round trip.</param>
    /// <returns>Whether the list reads back with the status <see cref="TokenStatuses.Invalid"/> at index 1.</returns>
    private static async ValueTask<bool> RunCwtAsync(
        IServiceProvider services,
        CancellationToken cancellationToken
    )
    {
        var service = services.GetRequiredService<ICwtStatusListTokenService>();
        var keyFactory = services.GetRequiredService<ISecretKeyFactory>();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signingKey = keyFactory.CreateEcc(new KeyMetadata { KeyId = "ec-status" }, ecdsa);
        var verificationKey = keyFactory.CreateEccPublicKey(
            new KeyMetadata { KeyId = "ec-status" },
            ecdsa
        );

        var list = new TokenStatusList(1);
        list.Add(TokenStatuses.Valid);
        list.Add(TokenStatuses.Invalid);
        var now = TimeProvider.System.GetUtcNow();
        var token = await service.IssueAsync(
            new CwtStatusListTokenParameters
            {
                Credentials = new CoseCredentials(signingKey, CoseAlgorithms.Es256),
                Issuer = Issuer,
                Uri = Uri,
                StatusList = list,
                ExpiresAt = now.AddMinutes(5),
            },
            cancellationToken
        );

        var statusListToken = await service.ReadAsync(
            token,
            Uri,
            new CwtValidationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                ValidationKeys = [verificationKey],
                ValidIssuers = [Issuer],
                TokenType = StatusListToken.CwtMediaType,
            },
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            cancellationToken
        );
        return statusListToken.StatusList.GetStatus(1) == TokenStatuses.Invalid;
    }

    /// <summary>
    /// A resolver that answers the one status list token it holds.
    /// </summary>
    /// <param name="token">The compact serialization of the status list token.</param>
    private sealed class StoredTokenResolver(string token) : IStatusListTokenResolver
    {
        /// <summary>
        /// Gets the bytes of the stored token.
        /// </summary>
        private ReadOnlyMemory<byte> Bytes { get; } = SecureEncoding.UTF8.GetBytes(token);

        /// <inheritdoc />
        public ValueTask<ReadOnlyMemory<byte>> ResolveAsync(
            string uri,
            string mediaType,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(Bytes);
    }
}
