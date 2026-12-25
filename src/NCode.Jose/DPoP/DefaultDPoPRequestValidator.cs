// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Replay;

namespace NCode.Jose.DPoP;

/// <summary>
/// Provides the default <see cref="IDPoPRequestValidator"/> that <c>AddJoseLibrary</c> registers, which runs the proof
/// service's checks, then the server's nonce, then the key the request is bound to, and last the replay check.
/// </summary>
/// <param name="proofService">The <see cref="IDPoPProofService"/> that validates the proof on its own.</param>
/// <param name="nonceService">The <see cref="IDPoPNonceService"/> that checks the proof's nonce.</param>
/// <param name="replayCache">The <see cref="IReplayCache"/> that records the proof as used.</param>
// See ADR-1627 decision 4, ADR-1630 decisions 3, 5 and 8, ADR-1631 decision 5, ADR-1659 decision 4 and ADR-1716.
internal class DefaultDPoPRequestValidator(
    IDPoPProofService proofService,
    IDPoPNonceService nonceService,
    IReplayCache replayCache
) : IDPoPRequestValidator
{
    /// <summary>
    /// Gets the <see cref="IDPoPProofService"/> that validates the proof on its own.
    /// </summary>
    private IDPoPProofService ProofService { get; } = proofService;

    /// <summary>
    /// Gets the <see cref="IDPoPNonceService"/> that checks the proof's nonce.
    /// </summary>
    private IDPoPNonceService NonceService { get; } = nonceService;

    /// <summary>
    /// Gets the <see cref="IReplayCache"/> that records the proof as used.
    /// </summary>
    private IReplayCache ReplayCache { get; } = replayCache;

    /// <inheritdoc />
    public async ValueTask<DPoPRequestValidationResult> ValidateAsync(
        string proofJwt,
        DPoPRequestValidationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(proofJwt);
        ArgumentNullException.ThrowIfNull(parameters);

        var proofParameters = parameters.Proof;

        // Refused before the proof service runs, so a service the host registers never sees a negative lifetime and
        // the replay entry's end never overflows. See ADR-1659 decision 4.
        DPoPProofLifetime.ThrowIfNegative(proofParameters, nameof(parameters));

        var proofResult = ProofService.ValidateProof(proofJwt, proofParameters);
        if (!proofResult.IsValid)
            return DPoPRequestValidationResult.Fail(
                proofResult.FailureCode,
                proofResult.FailureReason,
                null
            );

        var proof = proofResult.Proof;

        string? nonce = null;
        if (parameters.RequireNonce)
        {
            DPoPNonceValidationResult nonceResult;
            try
            {
                var nonceTask = parameters.Partition is { } noncePartition
                    ? NonceService.ValidateNonceAsync(
                        noncePartition,
                        proof.Nonce,
                        cancellationToken
                    )
                    : NonceService.ValidateNonceAsync(proof.Nonce, cancellationToken);
                nonceResult = await nonceTask.ConfigureAwait(false);
            }
            catch (Exception exception)
                when (exception is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                return DPoPRequestValidationResult.Fail(
                    DPoPValidationFailureCodes.NonceServiceUnavailable,
                    "The nonce service could not answer, so the DPoP proof's nonce was not checked.",
                    null,
                    exception
                );
            }

            if (!nonceResult.IsValid)
                return DPoPRequestValidationResult.Fail(
                    DPoPValidationFailureCodes.UseNonce,
                    "The DPoP proof must carry the nonce the server provided.",
                    nonceResult.NextNonce
                );

            nonce = nonceResult.NextNonce;
        }

        if (!IsBound(proof, parameters))
            return DPoPRequestValidationResult.Fail(
                DPoPValidationFailureCodes.BindingMismatch,
                "The DPoP proof's key is not the key the request is bound to.",
                nonce
            );

        var key = DPoPReplayKey.Create(proof.JwkThumbprint, proof.Jti);
        // See ADR-1629 decision 5: the entry is kept until the proof's iat plus its lifetime.
        var expiresAt = SaturatingTime.Add(proof.IssuedAt, proofParameters.Lifetime);

        bool added;
        try
        {
            var addTask = parameters.Partition is { } replayPartition
                ? ReplayCache.TryAddAsync(replayPartition, key, expiresAt, cancellationToken)
                : ReplayCache.TryAddAsync(key, expiresAt, cancellationToken);
            added = await addTask.ConfigureAwait(false);
        }
        catch (Exception exception)
            when (exception is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            return DPoPRequestValidationResult.Fail(
                DPoPValidationFailureCodes.ReplayCacheUnavailable,
                "The replay cache could not answer, so the DPoP proof's replay was not checked.",
                nonce,
                exception
            );
        }

        if (!added)
            return DPoPRequestValidationResult.Fail(
                DPoPValidationFailureCodes.ProofReplayed,
                "The DPoP proof has already been used.",
                nonce
            );

        return DPoPRequestValidationResult.Success(proof, nonce);
    }

    /// <summary>
    /// Checks that the proof's key is the key the request is bound to.
    /// </summary>
    /// <param name="proof">The validated proof.</param>
    /// <param name="parameters">The parameters that hold the expected thumbprint and the access token.</param>
    /// <returns><see langword="true"/> when the thumbprints are equal, or when nothing binds the request;
    /// otherwise <see langword="false"/>.</returns>
    private static bool IsBound(DPoPProof proof, DPoPRequestValidationParameters parameters)
    {
        var expected = parameters.ExpectedJwkThumbprint;
        if (expected is null)
            return string.IsNullOrEmpty(parameters.Proof.AccessToken);

        return string.Equals(expected, proof.JwkThumbprint, StringComparison.Ordinal);
    }
}
