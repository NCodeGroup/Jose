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

        Validate(parameters);

        var now = TimeProvider.GetUtcNow();
        var claims = CwtClaimsWriter.Build(parameters, now, Serializer, KeyConverter);
        var claimsSet = Serializer.EncodeMap(claims);

        var protectedHeaders = new Dictionary<CoseLabel, CoseValue>();
        if (parameters.TokenType is { } tokenType)
            protectedHeaders[CoseHeaderLabels.Type] = CoseValue.FromTextString(tokenType);

        // RFC 9597 §2; see ADR-1731 decision 2: the named claims are copied from the claims set, so they match it.
        if (parameters.HeaderClaims.Count != 0)
        {
            var headerClaims = new Dictionary<CoseLabel, CoseValue>(parameters.HeaderClaims.Count);
            foreach (var label in parameters.HeaderClaims)
            {
                if (!claims.TryGetValue(label, out var value))
                    throw new ArgumentException(
                        "A header claim names a claim the token does not carry.",
                        nameof(parameters)
                    );

                headerClaims[label] = value;
            }

            var encodedHeaderClaims = Serializer.EncodeMap(headerClaims);
            protectedHeaders[CoseHeaderLabels.CwtClaims] = CoseValue.FromEncodedValue(
                encodedHeaderClaims
            );
        }

        var encodingParameters = new CoseEncodingParameters
        {
            ProtectedHeaders = protectedHeaders,
            CertificateHeaders = parameters.CertificateHeaders,
        };
        var authenticated =
            parameters.Credentials.Algorithm.Kind == CoseAlgorithmKind.Signature
                ? await Serializer
                    .EncodeSign1Async(
                        claimsSet,
                        parameters.Credentials,
                        encodingParameters,
                        cancellationToken
                    )
                    .ConfigureAwait(false)
                : Serializer.EncodeMac0(claimsSet, parameters.Credentials, encodingParameters);

        var token = EncryptMessage(
            authenticated,
            parameters.EncryptionCredentials,
            parameters.EncryptionRecipients,
            parameters.EncryptionBaseIv,
            parameters.EncryptionPartialIv
        ) ?? authenticated;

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
        var (message, countersigningParameters) = ReadCountersignedMessage(token, parameters);
        var countersigned = await Serializer
            .CountersignAsync(
                message,
                parameters.Countersigner,
                countersigningParameters,
                cancellationToken
            )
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
        var (message, countersigningParameters) = ReadCountersignedMessage(token, parameters);
        return await Serializer
            .CountersignStandaloneAsync(
                message,
                parameters.Countersigner,
                countersigningParameters,
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Reads the COSE message of a token that is to be countersigned and builds the parameters of its countersigning.
    /// </summary>
    /// <param name="token">The encoded token, with or without the CWT tag.</param>
    /// <param name="parameters">The countersigner, and what the countersignature covers besides the token.</param>
    /// <returns>The COSE message and the parameters of its countersigning.</returns>
    /// <exception cref="ArgumentException">The token is encrypted.</exception>
    /// <exception cref="CoseException">The token is malformed.</exception>
    private (
        ReadOnlyMemory<byte> Message,
        CoseCountersigningParameters CountersigningParameters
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

        var countersigningParameters = new CoseCountersigningParameters
        {
            ExternalAad = parameters.ExternalAad,
            UntaggedMessageType = parameters.UntaggedMessageType,
        };
        return (message, countersigningParameters);
    }

    /// <inheritdoc />
    // One check when nothing listens (ADR-1639); see ADR-1680.
    public byte[] Encrypt(ReadOnlyMemory<byte> token, CwtEncryptionParameters parameters)
    {
        if (!Metrics.Encrypt.IsEnabled)
            return EncryptToken(token, parameters);

        return EncryptMeasured(token, parameters);
    }

    /// <summary>
    /// Encrypts a CWT and records the encryption's duration and span.
    /// </summary>
    /// <param name="token">The encoded token, with or without the CWT tag.</param>
    /// <param name="parameters">The credentials or the recipients that encrypt the token.</param>
    /// <returns>The encoded encrypted token.</returns>
    private byte[] EncryptMeasured(ReadOnlyMemory<byte> token, CwtEncryptionParameters parameters)
    {
        var algorithm = GetEncryptionAlgorithmTag(parameters);
        var measurement = Metrics.Encrypt.Start(algorithm);
        byte[] encrypted;
        try
        {
            encrypted = EncryptToken(token, parameters);
        }
        catch (Exception exception)
        {
            var failureCode = CwtMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, CancellationToken.None);
            throw;
        }

        measurement.RecordSuccess();
        return encrypted;
    }

    /// <summary>
    /// Gets the attribute value for the content encryption algorithm of encryption parameters, or
    /// <see cref="CwtMetrics.Other"/>.
    /// </summary>
    /// <param name="parameters">The parameters, or <see langword="null"/>.</param>
    /// <returns>The registered algorithm's name, or <see cref="CwtMetrics.Other"/>.</returns>
    private string GetEncryptionAlgorithmTag(CwtEncryptionParameters? parameters)
    {
        var algorithm = parameters?.Credentials?.Algorithm
            ?? parameters?.Recipients?.ContentAlgorithm;
        return CwtMetrics.GetAlgorithmTag(AlgorithmCatalog, algorithm?.Identifier);
    }

    /// <summary>
    /// Encrypts the message of a token, keeping the CWT tag when the token carries it.
    /// </summary>
    /// <param name="token">The encoded token, with or without the CWT tag.</param>
    /// <param name="parameters">The credentials or the recipients that encrypt the token.</param>
    /// <returns>The encoded encrypted token.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="parameters"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The token is encrypted, the parameters give neither or both of credentials
    /// and recipients, or the serializer refuses them.</exception>
    /// <exception cref="CoseException">The token is malformed, or its message carries no COSE tag.</exception>
    private byte[] EncryptToken(ReadOnlyMemory<byte> token, CwtEncryptionParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);

        if (parameters.Credentials is not null && parameters.Recipients is not null)
            throw new ArgumentException(
                "A token is encrypted with credentials or with recipients, not both.",
                nameof(parameters)
            );

        // The encryption encloses the tagged message, which the validator reads under its tag (RFC 8392 §7.1 step 5).
        var message = CwtTagging.RemoveTag(token);
        var info = Serializer.Inspect(message, null);

        // The validator reads an authenticated message inside one encryption layer; see ADR-1680 decision 2.
        if (info.MessageType is CoseMessageType.Encrypt0 or CoseMessageType.Encrypt)
            throw new ArgumentException(
                "Only a token whose message is signed or authenticated, not an encrypted one, is encrypted.",
                nameof(token)
            );

        var encrypted = EncryptMessage(
            message.Span,
            parameters.Credentials,
            parameters.Recipients,
            parameters.BaseIv,
            parameters.PartialIv
        )
            ?? throw new ArgumentException(
                "A token is encrypted with credentials or with recipients, and neither is given.",
                nameof(parameters)
            );

        // The message is shorter than the token only when the token carries the CWT tag.
        return message.Length == token.Length ? encrypted : CwtTagging.AddTag(encrypted);
    }

    /// <summary>
    /// Encrypts a tagged authenticated message as a <c>COSE_Encrypt0</c> message with credentials, or else as a
    /// <c>COSE_Encrypt</c> message with recipients, with no external additional authenticated data, which the validator
    /// decrypts with none.
    /// </summary>
    /// <param name="message">The encoded tagged authenticated message.</param>
    /// <param name="credentials">The credentials, or <see langword="null"/> to encrypt with the recipients.</param>
    /// <param name="recipients">The recipients, or <see langword="null"/>.</param>
    /// <param name="baseIv">The Base IV that <paramref name="partialIv"/> makes the nonce with, or
    /// <see langword="null"/> for a random <c>IV</c>.</param>
    /// <param name="partialIv">The Partial IV the encryption layer carries, or <see langword="null"/> for a random
    /// <c>IV</c>.</param>
    /// <returns>The encoded encrypted message, or <see langword="null"/> when neither credentials nor recipients are
    /// given.</returns>
    /// <exception cref="ArgumentException">The serializer refuses the credentials, the recipients, or the Base IV and
    /// Partial IV.</exception>
    private byte[]? EncryptMessage(
        ReadOnlySpan<byte> message,
        CoseCredentials? credentials,
        CoseRecipients? recipients,
        ReadOnlyMemory<byte>? baseIv,
        ReadOnlyMemory<byte>? partialIv
    )
    {
        // The encryption layer alone carries the Partial IV; see ADR-1741 decision 2.
        var encodingParameters = new CoseEncodingParameters
        {
            BaseIv = baseIv,
            PartialIv = partialIv,
        };
        if (credentials is not null)
            return Serializer.EncodeEncrypt0(message, credentials, encodingParameters);

        if (recipients is not null)
            return Serializer.EncodeEncrypt(message, recipients, encodingParameters);

        return null;
    }

    /// <summary>
    /// Refuses issuance parameters that no token can honour, before anything is signed.
    /// </summary>
    /// <param name="parameters">The claims and the protection of the token.</param>
    /// <exception cref="ArgumentException">The parameters are inconsistent.</exception>
    private static void Validate(CwtIssuanceParameters parameters)
    {
        // A Base IV or Partial IV with no encryption layer to carry it is refused, not ignored; see ADR-1741
        // decision 3.
        if (
            parameters.EncryptionCredentials is null
            && parameters.EncryptionRecipients is null
            && (
                parameters.EncryptionBaseIv is not null
                || parameters.EncryptionPartialIv is not null
            )
        )
            throw new ArgumentException(
                "A Base IV or a Partial IV is given to a token that is not encrypted.",
                nameof(parameters)
            );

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
