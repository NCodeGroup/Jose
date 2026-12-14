// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Buffers;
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
    /// <summary>
    /// The largest hash, in bytes, that the handler computes into a buffer on the stack; a larger one, which only an
    /// algorithm a caller registers can have, goes into a rented buffer.
    /// </summary>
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
        if (!decodedJwt.Payload.TryGetProperty(requirement.ClaimName, out var claim))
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
        if (!VerifyHash(hashFunction, hashSizeBytes, requirement.Value, tokenHash))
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

    /// <summary>
    /// Verifies a token hash claim against the value it covers, computing the hash into a buffer on the stack when it
    /// fits <see cref="StackAllocLimit"/> and into a rented buffer otherwise, as <see cref="TokenHash"/> does.
    /// </summary>
    /// <param name="hashFunction">The hash function of the token's signature algorithm.</param>
    /// <param name="hashSizeBytes">The output size, in bytes, of <paramref name="hashFunction"/>.</param>
    /// <param name="value">The value the claim covers, such as the access token.</param>
    /// <param name="tokenHash">The value of the token hash claim.</param>
    /// <returns>
    /// <see langword="true"/> when <paramref name="tokenHash"/> is the token hash of <paramref name="value"/>;
    /// otherwise, <see langword="false"/>.
    /// </returns>
    private static bool VerifyHash(
        HashFunctionDelegate hashFunction,
        int hashSizeBytes,
        string value,
        string tokenHash
    )
    {
        IDisposable? lease = null;
        try
        {
            scoped Span<byte> hashBuffer;
            if (hashSizeBytes <= StackAllocLimit)
            {
                hashBuffer = stackalloc byte[StackAllocLimit];
            }
            else
            {
                lease = BufferFactory.Rent(hashSizeBytes, isSensitive: false, out hashBuffer);
            }

            var hash = hashBuffer[..hashSizeBytes];
            return TokenHash.Verify(hashFunction, value, tokenHash, hash);
        }
        finally
        {
            lease?.Dispose();
        }
    }
}
