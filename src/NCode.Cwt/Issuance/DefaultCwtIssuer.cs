// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cose.Keys;
using NCode.Cwt.Claims;
using NCode.Cwt.Telemetry;
using NCode.Cwt.Tokens;

namespace NCode.Cwt.Issuance;

/// <summary>
/// Provides the default implementation of <see cref="ICwtIssuer"/>: the claims set is written in the deterministic
/// encoding and protected by a <c>COSE_Sign1</c> or <c>COSE_Mac0</c> message, which a <c>COSE_Encrypt0</c> or
/// <c>COSE_Encrypt</c> message may enclose.
/// </summary>
// See ADR-1410.
internal class DefaultCwtIssuer(
    ICoseSerializer serializer,
    ICoseKeyConverter keyConverter,
    TimeProvider timeProvider,
    ICoseAlgorithmCatalog algorithmCatalog,
    CwtMetrics metrics
) : ICwtIssuer
{
    private ICoseSerializer Serializer { get; } = serializer;
    private ICoseKeyConverter KeyConverter { get; } = keyConverter;
    private TimeProvider TimeProvider { get; } = timeProvider;

    /// <summary>
    /// Gets the registered COSE algorithms.
    /// </summary>
    private ICoseAlgorithmCatalog AlgorithmCatalog { get; } = algorithmCatalog;

    /// <summary>
    /// Gets the <see cref="CwtMetrics"/> that records each issuance's duration and span.
    /// </summary>
    private CwtMetrics Metrics { get; } = metrics;

    /// <inheritdoc />
    // One check, and no extra state machine when nothing listens (ADR-1639).
    public ValueTask<byte[]> IssueAsync(
        CwtIssuanceParameters parameters,
        CancellationToken cancellationToken
    )
    {
        if (!Metrics.Issue.IsEnabled)
            return IssueTokenAsync(parameters, cancellationToken);

        return IssueMeasuredAsync(parameters, cancellationToken);
    }

    /// <summary>
    /// Issues a CWT and records the issuance's duration and span inside this asynchronous method, so the caller's
    /// current activity is unchanged.
    /// </summary>
    /// <param name="parameters">The claims and the protection of the token.</param>
    /// <param name="cancellationToken">A token to cancel the signing.</param>
    /// <returns>The encoded token.</returns>
    private async ValueTask<byte[]> IssueMeasuredAsync(
        CwtIssuanceParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var algorithm = GetAlgorithmTag(parameters);
        var measurement = Metrics.Issue.Start(algorithm);
        byte[] token;
        try
        {
            token = await IssueTokenAsync(parameters, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            var failureCode = CwtMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, cancellationToken);
            throw;
        }

        measurement.RecordSuccess();
        return token;
    }

    /// <summary>
    /// Gets the attribute value for the algorithm of a token's outermost layer: the content encryption algorithm of an
    /// encrypted token, and otherwise its signature or message authentication code algorithm.
    /// </summary>
    /// <param name="parameters">The parameters, or <see langword="null"/>.</param>
    /// <returns>The registered algorithm's name, or <see cref="CwtMetrics.Other"/>.</returns>
    private string GetAlgorithmTag(CwtIssuanceParameters? parameters)
    {
        var algorithm = parameters?.EncryptionCredentials?.Algorithm
            ?? parameters?.EncryptionRecipients?.ContentAlgorithm
            ?? parameters?.Credentials?.Algorithm;
        return CwtMetrics.GetAlgorithmTag(AlgorithmCatalog, algorithm?.Identifier);
    }

    /// <summary>
    /// Issues a CWT.
    /// </summary>
    /// <param name="parameters">The claims and the protection of the token.</param>
    /// <param name="cancellationToken">A token to cancel the signing.</param>
    /// <returns>The encoded token.</returns>
    private async ValueTask<byte[]> IssueTokenAsync(
        CwtIssuanceParameters parameters,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(parameters);
        ArgumentNullException.ThrowIfNull(parameters.Credentials);
        ArgumentNullException.ThrowIfNull(parameters.Audiences);
        ArgumentNullException.ThrowIfNull(parameters.AdditionalClaims);

        Validate(parameters);

        var now = TimeProvider.GetUtcNow();
        var claims = CwtClaimsWriter.Build(parameters, now, Serializer, KeyConverter);
        var claimsSet = Serializer.EncodeMap(claims);

        var options = new CoseEncodingOptions
        {
            ProtectedHeaders = parameters.TokenType is { } tokenType
                ? new Dictionary<CoseLabel, CoseValue>
                {
                    [CoseHeaderLabels.Type] = CoseValue.FromTextString(tokenType),
                }
                : new Dictionary<CoseLabel, CoseValue>(),
            CertificateHeaders = parameters.CertificateHeaders,
        };
        var authenticated =
            parameters.Credentials.Algorithm.Kind == CoseAlgorithmKind.Signature
                ? await Serializer
                    .EncodeSign1Async(claimsSet, parameters.Credentials, options, cancellationToken)
                    .ConfigureAwait(false)
                : Serializer.EncodeMac0(claimsSet, parameters.Credentials, options);

        var token = authenticated;
        if (parameters.EncryptionCredentials is { } credentials)
        {
            var encryptionOptions = new CoseEncodingOptions();
            token = Serializer.EncodeEncrypt0(authenticated, credentials, encryptionOptions);
        }
        else if (parameters.EncryptionRecipients is { } recipients)
        {
            var encryptionOptions = new CoseEncodingOptions();
            token = Serializer.EncodeEncrypt(authenticated, recipients, encryptionOptions);
        }

        return parameters.WriteCwtTag ? CwtTagging.AddTag(token) : token;
    }

    /// <inheritdoc />
    // See ADR-1670.
    public ValueTask<byte[]> CountersignAsync(
        ReadOnlyMemory<byte> token,
        CwtCountersigningParameters parameters,
        CancellationToken cancellationToken
    )
    {
        if (!Metrics.Countersign.IsEnabled)
            return CountersignTokenAsync(token, parameters, cancellationToken);

        return CountersignMeasuredAsync(token, parameters, cancellationToken);
    }

    /// <inheritdoc />
    // See ADR-1670.
    public ValueTask<byte[]> CountersignStandaloneAsync(
        ReadOnlyMemory<byte> token,
        CwtCountersigningParameters parameters,
        CancellationToken cancellationToken
    )
    {
        if (!Metrics.Countersign.IsEnabled)
            return CountersignStandaloneTokenAsync(token, parameters, cancellationToken);

        return CountersignStandaloneMeasuredAsync(token, parameters, cancellationToken);
    }

    /// <summary>
    /// Countersigns a CWT and records the countersigning's duration and span inside this asynchronous method, so the
    /// caller's current activity is unchanged.
    /// </summary>
    /// <param name="token">The encoded token, with or without the CWT tag.</param>
    /// <param name="parameters">The countersigner, and what the countersignature covers besides the token.</param>
    /// <param name="cancellationToken">A token to cancel the countersigning.</param>
    /// <returns>The encoded token with the countersignature added.</returns>
    private async ValueTask<byte[]> CountersignMeasuredAsync(
        ReadOnlyMemory<byte> token,
        CwtCountersigningParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var algorithm = GetCountersignerAlgorithmTag(parameters);
        var measurement = Metrics.Countersign.Start(algorithm);
        byte[] countersigned;
        try
        {
            countersigned = await CountersignTokenAsync(token, parameters, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            var failureCode = CwtMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, cancellationToken);
            throw;
        }

        measurement.RecordSuccess();
        return countersigned;
    }

    /// <summary>
    /// Creates a standalone countersignature of a CWT and records the countersigning's duration and span inside this
    /// asynchronous method, so the caller's current activity is unchanged.
    /// </summary>
    /// <param name="token">The encoded token, with or without the CWT tag.</param>
    /// <param name="parameters">The countersigner, and what the countersignature covers besides the token.</param>
    /// <param name="cancellationToken">A token to cancel the countersigning.</param>
    /// <returns>The encoded standalone countersignature.</returns>
    private async ValueTask<byte[]> CountersignStandaloneMeasuredAsync(
        ReadOnlyMemory<byte> token,
        CwtCountersigningParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var algorithm = GetCountersignerAlgorithmTag(parameters);
        var measurement = Metrics.Countersign.Start(algorithm);
        byte[] countersignature;
        try
        {
            countersignature = await CountersignStandaloneTokenAsync(
                    token,
                    parameters,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            var failureCode = CwtMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, cancellationToken);
            throw;
        }

        measurement.RecordSuccess();
        return countersignature;
    }

    /// <summary>
    /// Gets the attribute value for the algorithm of a countersigner, or <see cref="CwtMetrics.Other"/>.
    /// </summary>
    /// <param name="parameters">The parameters, or <see langword="null"/>.</param>
    /// <returns>The registered algorithm's name, or <see cref="CwtMetrics.Other"/>.</returns>
    private string GetCountersignerAlgorithmTag(CwtCountersigningParameters? parameters)
    {
        var algorithm = parameters?.Countersigner?.Credentials.Algorithm;
        return CwtMetrics.GetAlgorithmTag(AlgorithmCatalog, algorithm?.Identifier);
    }

    /// <summary>
    /// Countersigns the body of a token's message, keeping the CWT tag when the token carries it.
    /// </summary>
    /// <param name="token">The encoded token, with or without the CWT tag.</param>
    /// <param name="parameters">The countersigner, and what the countersignature covers besides the token.</param>
    /// <param name="cancellationToken">A token to cancel the countersigning.</param>
    /// <returns>The encoded token with the countersignature added.</returns>
    /// <exception cref="ArgumentException">The token is encrypted, or the countersigner or the token is refused.
    /// </exception>
    /// <exception cref="CoseException">The token is malformed.</exception>
    private async ValueTask<byte[]> CountersignTokenAsync(
        ReadOnlyMemory<byte> token,
        CwtCountersigningParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var (message, options) = ReadCountersignedMessage(token, parameters);
        var countersigned = await Serializer
            .CountersignAsync(message, parameters.Countersigner, options, cancellationToken)
            .ConfigureAwait(false);

        // The message is shorter than the token only when the token carries the CWT tag.
        return message.Length == token.Length ? countersigned : CwtTagging.AddTag(countersigned);
    }

    /// <summary>
    /// Creates a standalone countersignature of the body of a token's message.
    /// </summary>
    /// <param name="token">The encoded token, with or without the CWT tag.</param>
    /// <param name="parameters">The countersigner, and what the countersignature covers besides the token.</param>
    /// <param name="cancellationToken">A token to cancel the countersigning.</param>
    /// <returns>The encoded standalone countersignature.</returns>
    /// <exception cref="ArgumentException">The token is encrypted, or the countersigner or the token is refused.
    /// </exception>
    /// <exception cref="CoseException">The token is malformed.</exception>
    private async ValueTask<byte[]> CountersignStandaloneTokenAsync(
        ReadOnlyMemory<byte> token,
        CwtCountersigningParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var (message, options) = ReadCountersignedMessage(token, parameters);
        return await Serializer
            .CountersignStandaloneAsync(
                message,
                parameters.Countersigner,
                options,
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Reads the COSE message of a token that is to be countersigned and builds the options of its countersigning.
    /// </summary>
    /// <param name="token">The encoded token, with or without the CWT tag.</param>
    /// <param name="parameters">The countersigner, and what the countersignature covers besides the token.</param>
    /// <returns>The COSE message and the options of its countersigning.</returns>
    /// <exception cref="ArgumentException">The token is encrypted.</exception>
    /// <exception cref="CoseException">The token is malformed.</exception>
    private (
        ReadOnlyMemory<byte> Message,
        CoseCountersigningOptions Options
    ) ReadCountersignedMessage(ReadOnlyMemory<byte> token, CwtCountersigningParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        ArgumentNullException.ThrowIfNull(parameters.Countersigner);

        var message = CwtTagging.RemoveTag(token);
        var info = Serializer.Inspect(message, parameters.UntaggedMessageType);

        // An encrypted token's countersignature would attest its ciphertext, not its claims; see ADR-1670 decision 4.
        if (info.MessageType is not (CoseMessageType.Sign1 or CoseMessageType.Mac0))
        {
            throw new ArgumentException(
                "Only a token whose message is a COSE_Sign1 or a COSE_Mac0, not an encrypted one, is countersigned.",
                nameof(token)
            );
        }

        var options = new CoseCountersigningOptions
        {
            ExternalAad = parameters.ExternalAad,
            UntaggedMessageType = parameters.UntaggedMessageType,
        };
        return (message, options);
    }

    private static void Validate(CwtIssuanceParameters parameters)
    {
        if (
            parameters.Credentials.Algorithm.Kind
            is not (CoseAlgorithmKind.Signature or CoseAlgorithmKind.Mac)
        )
            throw new ArgumentException(
                "The credentials must use a signature or a message authentication code algorithm.",
                nameof(parameters)
            );

        if (
            parameters.EncryptionCredentials is not null
            && parameters.EncryptionRecipients is not null
        )
            throw new ArgumentException(
                "A token is encrypted with credentials or with recipients, not both.",
                nameof(parameters)
            );

        foreach (var label in parameters.AdditionalClaims.Keys)
        {
            if (
                !label.IsText
                && label.IntegerValue is >= CwtClaimKeys.Issuer and <= CwtClaimKeys.Confirmation
            )
                throw new ArgumentException(
                    "The claims with the keys one through eight are set from the typed members.",
                    nameof(parameters)
                );
        }

        if (
            parameters.ExpiresAt is { } expiresAt
            && (
                (parameters.NotBefore is { } notBefore && expiresAt <= notBefore)
                || (parameters.IssuedAt is { } issuedAt && expiresAt <= issuedAt)
            )
        )
            throw new ArgumentException(
                "The expiration time must be after the not-before time and the issued-at time.",
                nameof(parameters)
            );
    }
}
