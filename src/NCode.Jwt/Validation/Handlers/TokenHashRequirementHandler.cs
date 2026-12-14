// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Json;

namespace NCode.Jwt.Validation;

/// <summary>
/// Handles <see cref="TokenHashRequirement"/> by asserting a token hash claim is the hash of the value it covers, with
/// the hash function of the algorithm the token's <c>alg</c> header names.
/// </summary>
/// <param name="algorithmCollectionProvider">An <see cref="IAlgorithmCollectionProvider"/> that provides the registered
/// signature algorithms, which know the hash function of each.</param>
// See ADR-1643 decision 5 and ADR-1644.
internal sealed class TokenHashRequirementHandler(
    IAlgorithmCollectionProvider algorithmCollectionProvider
) : JwtValidationHandler<TokenHashRequirement>
{
    private const int StackAllocLimit = 128;

    /// <summary>
    /// Gets the <see cref="IAlgorithmCollectionProvider"/> that provides the registered signature algorithms.
    /// </summary>
    private IAlgorithmCollectionProvider AlgorithmCollectionProvider { get; } =
        algorithmCollectionProvider;

    /// <inheritdoc />
    protected override ValueTask HandleRequirementAsync(
        JwtValidationContext context,
        TokenHashRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        var decodedJwt = context.DecodedJwt;
        if (
            !decodedJwt.Payload.TryGetProperty(requirement.ClaimName, out var claim)
            || claim.IsNullOrUndefined()
        )
        {
            if (requirement.RequireClaim)
            {
                context.Fail(
                    requirement.FailureCode,
                    $"The claim '{requirement.ClaimName}' is missing."
                );
            }
            else
            {
                context.Succeed(requirement);
            }

            return ValueTask.CompletedTask;
        }

        if (claim.ValueKind != JsonValueKind.String)
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidClaim,
                $"The claim '{requirement.ClaimName}' is not a JSON string."
            );
            return ValueTask.CompletedTask;
        }

        var algorithms = AlgorithmCollectionProvider.Collection;
        if (
            !decodedJwt.Header.TryGetPropertyValue<string>(JoseClaimNames.Header.Alg, out var code)
            || !algorithms.TryGetSignatureAlgorithm(code, out var algorithm)
        )
        {
            context.Fail(
                requirement.FailureCode,
                "The token's signature algorithm is not a registered signature algorithm."
            );
            return ValueTask.CompletedTask;
        }

        var hashFunction = algorithm.GetTokenHashFunction(
            decodedJwt.SigningKey,
            out var hashSizeBytes
        );
        var tokenHash = claim.GetString() ?? string.Empty;
        Span<byte> hashBuffer =
            hashSizeBytes <= StackAllocLimit
                ? stackalloc byte[StackAllocLimit]
                : new byte[hashSizeBytes];
        if (
            !TokenHash.Verify(
                hashFunction,
                requirement.Value,
                tokenHash,
                hashBuffer[..hashSizeBytes]
            )
        )
        {
            context.Fail(
                requirement.FailureCode,
                $"The claim '{requirement.ClaimName}' does not match the value it covers."
            );
            return ValueTask.CompletedTask;
        }

        context.Succeed(requirement);
        return ValueTask.CompletedTask;
    }
}
