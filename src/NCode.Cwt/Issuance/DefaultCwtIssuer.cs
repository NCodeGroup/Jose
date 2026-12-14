// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cose.Keys;
using NCode.Cwt.Claims;
using NCode.Cwt.Telemetry;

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
    // Major type 6 with a one-byte argument (RFC 8949 §3.1), which carries tag 61.
    private const byte CborTagWithOneByteArgument = 0xD8;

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
                ? await Serializer.EncodeSign1Async(
                    claimsSet,
                    parameters.Credentials,
                    options,
                    cancellationToken
                )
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

        return parameters.WriteCwtTag
            ? [CborTagWithOneByteArgument, (byte)CwtConstants.Tag, .. token]
            : token;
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
