// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using NCode.Buffers;
using NCode.Cose.Messages;
using NCode.Cose.Telemetry;

namespace NCode.Cose;

// Each operation checks once whether anything listens, and runs its own code when nothing does (ADR-1639). An
// asynchronous operation starts its span inside an asynchronous method, and a synchronous one ends its span before it
// returns or throws, so the caller's current activity is the same before and after each call.
internal partial class DefaultCoseSerializer
{
    /// <inheritdoc />
    public ValueTask<byte[]> EncodeSign1Async(
        ReadOnlyMemory<byte> content,
        CoseCredentials credentials,
        CoseEncodingParameters parameters,
        CancellationToken cancellationToken
    )
    {
        if (!Metrics.Sign.IsEnabled)
            return EncodeSign1MessageAsync(content, credentials, parameters, cancellationToken);

        return EncodeSign1MeasuredAsync(content, credentials, parameters, cancellationToken);
    }

    /// <summary>
    /// Signs content as a <c>COSE_Sign1</c> message and records the signing's duration and span inside this
    /// asynchronous method, so the caller's current activity is unchanged.
    /// </summary>
    /// <param name="content">The content.</param>
    /// <param name="credentials">The signing key and its signature algorithm.</param>
    /// <param name="parameters">The header parameters and the encoding choices.</param>
    /// <param name="cancellationToken">A token to cancel the signing.</param>
    /// <returns>The encoded message.</returns>
    private async ValueTask<byte[]> EncodeSign1MeasuredAsync(
        ReadOnlyMemory<byte> content,
        CoseCredentials credentials,
        CoseEncodingParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var algorithm = GetAlgorithmTag(credentials);
        var measurement = Metrics.Sign.Start(algorithm, CoseMetrics.Sign1MessageType);
        byte[] message;
        try
        {
            message = await EncodeSign1MessageAsync(
                    content,
                    credentials,
                    parameters,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            var failureCode = CoseMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, cancellationToken);
            throw;
        }

        measurement.RecordSuccess();
        return message;
    }

    /// <inheritdoc />
    public ValueTask<byte[]> EncodeSignAsync(
        ReadOnlyMemory<byte> content,
        IReadOnlyList<CoseSigner> signers,
        CoseEncodingParameters parameters,
        CancellationToken cancellationToken
    )
    {
        if (!Metrics.Sign.IsEnabled)
            return EncodeSignMessageAsync(content, signers, parameters, cancellationToken);

        return EncodeSignMeasuredAsync(content, signers, parameters, cancellationToken);
    }

    /// <summary>
    /// Signs content as a <c>COSE_Sign</c> message and records the signing's duration and span inside this
    /// asynchronous method, so the caller's current activity is unchanged.
    /// </summary>
    /// <param name="content">The content.</param>
    /// <param name="signers">The signers; at least one.</param>
    /// <param name="parameters">The header parameters and the encoding choices.</param>
    /// <param name="cancellationToken">A token to cancel the signing.</param>
    /// <returns>The encoded message.</returns>
    private async ValueTask<byte[]> EncodeSignMeasuredAsync(
        ReadOnlyMemory<byte> content,
        IReadOnlyList<CoseSigner> signers,
        CoseEncodingParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var algorithm = GetAlgorithmTag(signers);
        var measurement = Metrics.Sign.Start(algorithm, CoseMetrics.SignMessageType);
        byte[] message;
        try
        {
            message = await EncodeSignMessageAsync(content, signers, parameters, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            var failureCode = CoseMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, cancellationToken);
            throw;
        }

        measurement.RecordSuccess();
        return message;
    }

    /// <inheritdoc />
    public CoseVerifiedMessage Verify(
        ReadOnlyMemory<byte> message,
        CoseVerificationParameters parameters
    )
    {
        var recorder = Metrics.Verify;
        if (!recorder.IsEnabled)
            return VerifyMessage(message, parameters);

        var (algorithm, messageType) = GetMessageTags(message, parameters);
        var measurement = recorder.Start(algorithm, messageType);
        CoseVerifiedMessage verified;
        try
        {
            verified = VerifyMessage(message, parameters);
        }
        catch (Exception exception)
        {
            var failureCode = CoseMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, CancellationToken.None);
            throw;
        }

        measurement.RecordSuccess();
        return verified;
    }

    /// <inheritdoc />
    // See ADR-1739.
    public ValueTask<CoseVerifiedMessage> VerifyAsync(
        ReadOnlyMemory<byte> message,
        CoseVerificationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        if (!Metrics.Verify.IsEnabled)
            return VerifyMessageAsync(message, parameters, cancellationToken);

        return VerifyMeasuredAsync(message, parameters, cancellationToken);
    }

    /// <summary>
    /// Verifies a signed or authenticated message and records the verification's duration and span inside this
    /// asynchronous method, so the caller's current activity is unchanged.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the verifier accepts.</param>
    /// <param name="cancellationToken">A token passed to the key service that unwraps a recipient's MAC key.</param>
    /// <returns>The verified message.</returns>
    // See ADR-1739.
    private async ValueTask<CoseVerifiedMessage> VerifyMeasuredAsync(
        ReadOnlyMemory<byte> message,
        CoseVerificationParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var (algorithm, messageType) = GetMessageTags(message, parameters);
        var measurement = Metrics.Verify.Start(algorithm, messageType);
        CoseVerifiedMessage verified;
        try
        {
            verified = await VerifyMessageAsync(message, parameters, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            var failureCode = CoseMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, cancellationToken);
            throw;
        }

        measurement.RecordSuccess();
        return verified;
    }

    /// <inheritdoc />
    public byte[] EncodeMac0(
        ReadOnlySpan<byte> content,
        CoseCredentials credentials,
        CoseEncodingParameters parameters
    )
    {
        var recorder = Metrics.Mac;
        if (!recorder.IsEnabled)
            return EncodeMac0Message(content, credentials, parameters);

        var algorithm = GetAlgorithmTag(credentials);
        var measurement = recorder.Start(algorithm, CoseMetrics.Mac0MessageType);
        byte[] message;
        try
        {
            message = EncodeMac0Message(content, credentials, parameters);
        }
        catch (Exception exception)
        {
            var failureCode = CoseMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, CancellationToken.None);
            throw;
        }

        measurement.RecordSuccess();
        return message;
    }

    /// <inheritdoc />
    public byte[] EncodeMac(
        ReadOnlySpan<byte> content,
        CoseRecipients recipients,
        CoseEncodingParameters parameters
    )
    {
        var recorder = Metrics.Mac;
        if (!recorder.IsEnabled)
            return EncodeMacMessage(content, recipients, parameters);

        var algorithm = GetAlgorithmTag(recipients);
        var measurement = recorder.Start(algorithm, CoseMetrics.MacMessageType);
        byte[] message;
        try
        {
            message = EncodeMacMessage(content, recipients, parameters);
        }
        catch (Exception exception)
        {
            var failureCode = CoseMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, CancellationToken.None);
            throw;
        }

        measurement.RecordSuccess();
        return message;
    }

    /// <inheritdoc />
    public byte[] EncodeEncrypt0(
        ReadOnlySpan<byte> content,
        CoseCredentials credentials,
        CoseEncodingParameters parameters
    )
    {
        var recorder = Metrics.Encrypt;
        if (!recorder.IsEnabled)
            return EncodeEncrypt0Message(content, credentials, parameters);

        var algorithm = GetAlgorithmTag(credentials);
        var measurement = recorder.Start(algorithm, CoseMetrics.Encrypt0MessageType);
        byte[] message;
        try
        {
            message = EncodeEncrypt0Message(content, credentials, parameters);
        }
        catch (Exception exception)
        {
            var failureCode = CoseMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, CancellationToken.None);
            throw;
        }

        measurement.RecordSuccess();
        return message;
    }

    /// <inheritdoc />
    public byte[] EncodeEncrypt(
        ReadOnlySpan<byte> content,
        CoseRecipients recipients,
        CoseEncodingParameters parameters
    )
    {
        var recorder = Metrics.Encrypt;
        if (!recorder.IsEnabled)
            return EncodeEncryptMessage(content, recipients, parameters);

        var algorithm = GetAlgorithmTag(recipients);
        var measurement = recorder.Start(algorithm, CoseMetrics.EncryptMessageType);
        byte[] message;
        try
        {
            message = EncodeEncryptMessage(content, recipients, parameters);
        }
        catch (Exception exception)
        {
            var failureCode = CoseMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, CancellationToken.None);
            throw;
        }

        measurement.RecordSuccess();
        return message;
    }

    /// <inheritdoc />
    // The overload that takes a writer decrypts and records the decryption, so it is recorded in one place, and its
    // writer here is a sensitive buffer, so only the content the call returns is an array (ADR-1693).
    public CoseVerifiedMessage Decrypt(
        ReadOnlyMemory<byte> message,
        CoseDecryptionParameters parameters
    )
    {
        using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
        var plaintext = buffer;
        var decrypted = Decrypt(message, parameters, ref plaintext);
        return new CoseVerifiedMessage
        {
            MessageType = decrypted.MessageType,
            Content = buffer.WrittenSpan.ToArray(),
            ProtectedHeaders = decrypted.ProtectedHeaders,
            UnprotectedHeaders = decrypted.UnprotectedHeaders,
            Algorithm = decrypted.Algorithm,
            Key = decrypted.Key,
            Recipient = decrypted.Recipient,
        };
    }

    /// <inheritdoc />
    public CoseDecryptedMessage Decrypt<TWriter>(
        ReadOnlyMemory<byte> message,
        CoseDecryptionParameters parameters,
        ref TWriter plaintext
    )
        where TWriter : IBufferWriter<byte>, allows ref struct
    {
        var recorder = Metrics.Decrypt;
        if (!recorder.IsEnabled)
            return DecryptMessage(message, parameters, ref plaintext);

        var (algorithm, messageType) = GetMessageTags(message, parameters);
        var measurement = recorder.Start(algorithm, messageType);
        CoseDecryptedMessage decrypted;
        try
        {
            decrypted = DecryptMessage(message, parameters, ref plaintext);
        }
        catch (Exception exception)
        {
            var failureCode = CoseMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, CancellationToken.None);
            throw;
        }

        measurement.RecordSuccess();
        return decrypted;
    }

    /// <inheritdoc />
    // The plaintext goes to a sensitive buffer, as the synchronous overload's does (ADR-1693). See ADR-1733.
    public async ValueTask<CoseVerifiedMessage> DecryptAsync(
        ReadOnlyMemory<byte> message,
        CoseDecryptionParameters parameters,
        CancellationToken cancellationToken
    )
    {
        using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
        var decrypted = await DecryptAsync(message, parameters, buffer, cancellationToken)
            .ConfigureAwait(false);
        return new CoseVerifiedMessage
        {
            MessageType = decrypted.MessageType,
            Content = buffer.WrittenSpan.ToArray(),
            ProtectedHeaders = decrypted.ProtectedHeaders,
            UnprotectedHeaders = decrypted.UnprotectedHeaders,
            Algorithm = decrypted.Algorithm,
            Key = decrypted.Key,
            Recipient = decrypted.Recipient,
        };
    }

    /// <inheritdoc />
    // See ADR-1733.
    public ValueTask<CoseDecryptedMessage> DecryptAsync(
        ReadOnlyMemory<byte> message,
        CoseDecryptionParameters parameters,
        IBufferWriter<byte> plaintext,
        CancellationToken cancellationToken
    )
    {
        if (!Metrics.Decrypt.IsEnabled)
            return DecryptMessageAsync(message, parameters, plaintext, cancellationToken);

        return DecryptMeasuredAsync(message, parameters, plaintext, cancellationToken);
    }

    /// <summary>
    /// Decrypts an encrypted message and records the decryption's duration and span inside this asynchronous method,
    /// so the caller's current activity is unchanged.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the decrypting party accepts.</param>
    /// <param name="plaintext">The writer that receives the plaintext.</param>
    /// <param name="cancellationToken">A token to cancel the decryption.</param>
    /// <returns>What decrypted the message.</returns>
    // See ADR-1733.
    private async ValueTask<CoseDecryptedMessage> DecryptMeasuredAsync(
        ReadOnlyMemory<byte> message,
        CoseDecryptionParameters parameters,
        IBufferWriter<byte> plaintext,
        CancellationToken cancellationToken
    )
    {
        var (algorithm, messageType) = GetMessageTags(message, parameters);
        var measurement = Metrics.Decrypt.Start(algorithm, messageType);
        CoseDecryptedMessage decrypted;
        try
        {
            decrypted = await DecryptMessageAsync(message, parameters, plaintext, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            var failureCode = CoseMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, cancellationToken);
            throw;
        }

        measurement.RecordSuccess();
        return decrypted;
    }

    /// <inheritdoc />
    public ValueTask<byte[]> CountersignAsync(
        ReadOnlyMemory<byte> message,
        CoseSigner countersigner,
        CoseCountersigningParameters parameters,
        CancellationToken cancellationToken
    )
    {
        if (!Metrics.Countersign.IsEnabled)
            return CountersignMessageAsync(message, countersigner, parameters, cancellationToken);

        return CountersignMeasuredAsync(message, countersigner, parameters, cancellationToken);
    }

    /// <summary>
    /// Countersigns a message and records the countersigning's duration and span inside this asynchronous method, so
    /// the caller's current activity is unchanged.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="countersigner">The countersigner's credentials and header parameters.</param>
    /// <param name="parameters">The layer to counter, and what the countersignature covers besides the message.</param>
    /// <param name="cancellationToken">A token to cancel the countersigning.</param>
    /// <returns>The encoded message with the countersignature added.</returns>
    private async ValueTask<byte[]> CountersignMeasuredAsync(
        ReadOnlyMemory<byte> message,
        CoseSigner countersigner,
        CoseCountersigningParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var (algorithm, messageType) = GetCountersignTags(message, countersigner, parameters);
        var measurement = Metrics.Countersign.Start(algorithm, messageType);
        byte[] countersigned;
        try
        {
            countersigned = await CountersignMessageAsync(
                    message,
                    countersigner,
                    parameters,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            var failureCode = CoseMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, cancellationToken);
            throw;
        }

        measurement.RecordSuccess();
        return countersigned;
    }

    /// <inheritdoc />
    public ValueTask<byte[]> CountersignAbbreviatedAsync(
        ReadOnlyMemory<byte> message,
        CoseCredentials credentials,
        CoseCountersigningParameters parameters,
        CancellationToken cancellationToken
    )
    {
        if (!Metrics.Countersign.IsEnabled)
            return CountersignAbbreviatedMessageAsync(
                message,
                credentials,
                parameters,
                cancellationToken
            );

        return CountersignAbbreviatedMeasuredAsync(
            message,
            credentials,
            parameters,
            cancellationToken
        );
    }

    /// <summary>
    /// Adds an abbreviated countersignature to a message and records the countersigning's duration and span inside this
    /// asynchronous method, so the caller's current activity is unchanged.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="credentials">The countersigner's key and its signature algorithm.</param>
    /// <param name="parameters">The layer to counter, and what the countersignature covers besides the message.</param>
    /// <param name="cancellationToken">A token to cancel the countersigning.</param>
    /// <returns>The encoded message with the countersignature added.</returns>
    private async ValueTask<byte[]> CountersignAbbreviatedMeasuredAsync(
        ReadOnlyMemory<byte> message,
        CoseCredentials credentials,
        CoseCountersigningParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var (algorithm, messageType) = GetCountersignTags(message, credentials, parameters);
        var measurement = Metrics.Countersign.Start(algorithm, messageType);
        byte[] countersigned;
        try
        {
            countersigned = await CountersignAbbreviatedMessageAsync(
                    message,
                    credentials,
                    parameters,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            var failureCode = CoseMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, cancellationToken);
            throw;
        }

        measurement.RecordSuccess();
        return countersigned;
    }

    /// <inheritdoc />
    // See ADR-1670 decision 6.
    public ValueTask<byte[]> CountersignStandaloneAsync(
        ReadOnlyMemory<byte> message,
        CoseSigner countersigner,
        CoseCountersigningParameters parameters,
        CancellationToken cancellationToken
    )
    {
        if (!Metrics.Countersign.IsEnabled)
            return CountersignStandaloneMessageAsync(
                message,
                countersigner,
                parameters,
                cancellationToken
            );

        return CountersignStandaloneMeasuredAsync(
            message,
            countersigner,
            parameters,
            cancellationToken
        );
    }

    /// <summary>
    /// Creates a standalone countersignature and records the countersigning's duration and span inside this
    /// asynchronous method, so the caller's current activity is unchanged.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="countersigner">The countersigner's credentials and header parameters.</param>
    /// <param name="parameters">The layer to counter, and what the countersignature covers besides the message.</param>
    /// <param name="cancellationToken">A token to cancel the countersigning.</param>
    /// <returns>The encoded standalone countersignature.</returns>
    // See ADR-1670 decision 6.
    private async ValueTask<byte[]> CountersignStandaloneMeasuredAsync(
        ReadOnlyMemory<byte> message,
        CoseSigner countersigner,
        CoseCountersigningParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var (algorithm, messageType) = GetCountersignTags(message, countersigner, parameters);
        var measurement = Metrics.Countersign.Start(algorithm, messageType);
        byte[] countersignature;
        try
        {
            countersignature = await CountersignStandaloneMessageAsync(
                    message,
                    countersigner,
                    parameters,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            var failureCode = CoseMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, cancellationToken);
            throw;
        }

        measurement.RecordSuccess();
        return countersignature;
    }

    /// <inheritdoc />
    // See ADR-1670 decision 6.
    public CoseCountersignatureResult VerifyStandaloneCountersignature(
        ReadOnlyMemory<byte> message,
        ReadOnlyMemory<byte> countersignature,
        CoseCountersignatureTarget target,
        CoseCountersignatureParameters parameters
    )
    {
        var recorder = Metrics.VerifyCountersignatures;
        if (!recorder.IsEnabled)
        {
            return VerifyStandaloneCountersignatureMessage(
                message,
                countersignature,
                target,
                parameters
            );
        }

        var (algorithm, messageType) = GetMessageTags(message, parameters);
        var measurement = recorder.Start(algorithm, messageType);
        CoseCountersignatureResult result;
        try
        {
            result = VerifyStandaloneCountersignatureMessage(
                message,
                countersignature,
                target,
                parameters
            );
        }
        catch (Exception exception)
        {
            var failureCode = CoseMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, CancellationToken.None);
            throw;
        }

        measurement.RecordSuccess();
        return result;
    }

    /// <inheritdoc />
    public IReadOnlyList<CoseCountersignatureResult> VerifyCountersignatures(
        ReadOnlyMemory<byte> message,
        CoseCountersignatureParameters parameters
    )
    {
        var recorder = Metrics.VerifyCountersignatures;
        if (!recorder.IsEnabled)
            return VerifyCountersignaturesMessage(message, parameters);

        var (algorithm, messageType) = GetMessageTags(message, parameters);
        var measurement = recorder.Start(algorithm, messageType);
        List<CoseCountersignatureResult> results;
        try
        {
            results = VerifyCountersignaturesMessage(message, parameters);
        }
        catch (Exception exception)
        {
            var failureCode = CoseMetrics.GetFailureCode(exception);
            measurement.RecordException(exception, failureCode, CancellationToken.None);
            throw;
        }

        measurement.RecordSuccess();
        return results;
    }

    /// <summary>
    /// Gets the attribute value for the content algorithm of recipients, or <see cref="CoseMetrics.Other"/>.
    /// </summary>
    /// <param name="recipients">The recipients, or <see langword="null"/>.</param>
    /// <returns>The attribute value.</returns>
    private string GetAlgorithmTag(CoseRecipients? recipients)
    {
        var identifier = recipients?.ContentAlgorithm.Identifier;
        return CoseMetrics.GetAlgorithmTag(AlgorithmCatalog, identifier);
    }

    /// <summary>
    /// Gets the attribute value for the algorithm of credentials, or <see cref="CoseMetrics.Other"/>.
    /// </summary>
    /// <param name="credentials">The credentials, or <see langword="null"/>.</param>
    /// <returns>The attribute value.</returns>
    private string GetAlgorithmTag(CoseCredentials? credentials)
    {
        var identifier = credentials?.Algorithm.Identifier;
        return CoseMetrics.GetAlgorithmTag(AlgorithmCatalog, identifier);
    }

    /// <summary>
    /// Gets the attribute value for the algorithm of the first signer, or <see cref="CoseMetrics.Other"/>.
    /// </summary>
    /// <param name="signers">The signers, or <see langword="null"/>.</param>
    /// <returns>The attribute value.</returns>
    private string GetAlgorithmTag(IReadOnlyList<CoseSigner>? signers)
    {
        var signer = signers is { Count: > 0 } ? signers[0] : null;
        return GetAlgorithmTag(signer?.Credentials);
    }

    /// <summary>
    /// Gets the attribute values of a message to verify, as <see cref="ReadMessageTags"/> reads them.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the verifier accepts, or <see langword="null"/>.</param>
    /// <returns>The algorithm and message type attribute values.</returns>
    private (string Algorithm, string MessageType) GetMessageTags(
        ReadOnlyMemory<byte> message,
        CoseVerificationParameters? parameters
    )
    {
        var untaggedMessageType = parameters?.UntaggedMessageType;
        return ReadMessageTags(message, untaggedMessageType);
    }

    /// <summary>
    /// Gets the attribute values of a message to decrypt, as <see cref="ReadMessageTags"/> reads them.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the decrypting party accepts, or <see langword="null"/>.</param>
    /// <returns>The algorithm and message type attribute values.</returns>
    private (string Algorithm, string MessageType) GetMessageTags(
        ReadOnlyMemory<byte> message,
        CoseDecryptionParameters? parameters
    )
    {
        var untaggedMessageType = parameters?.UntaggedMessageType;
        return ReadMessageTags(message, untaggedMessageType);
    }

    /// <summary>
    /// Gets the attribute values of a message to countersign: the countersigner's algorithm, and the message's type as
    /// <see cref="ReadMessageTags"/> reads it.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="credentials">The countersigner's credentials, or <see langword="null"/>.</param>
    /// <param name="parameters">What the countersigning covers, or <see langword="null"/>.</param>
    /// <returns>The algorithm and message type attribute values.</returns>
    private (string Algorithm, string MessageType) GetCountersignTags(
        ReadOnlyMemory<byte> message,
        CoseCredentials? credentials,
        CoseCountersigningParameters? parameters
    )
    {
        var algorithm = GetAlgorithmTag(credentials);
        var untaggedMessageType = parameters?.UntaggedMessageType;
        var (_, messageType) = ReadMessageTags(message, untaggedMessageType);
        return (algorithm, messageType);
    }

    /// <summary>
    /// Gets the attribute values of a message to countersign, as the overload for credentials reads them.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="countersigner">The countersigner, or <see langword="null"/>.</param>
    /// <param name="parameters">What the countersigning covers, or <see langword="null"/>.</param>
    /// <returns>The algorithm and message type attribute values.</returns>
    private (string Algorithm, string MessageType) GetCountersignTags(
        ReadOnlyMemory<byte> message,
        CoseSigner? countersigner,
        CoseCountersigningParameters? parameters
    )
    {
        var credentials = countersigner?.Credentials;
        return GetCountersignTags(message, credentials, parameters);
    }

    /// <summary>
    /// Gets the attribute values of a message whose countersignatures are verified, as <see cref="ReadMessageTags"/>
    /// reads them.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the verifier accepts, or <see langword="null"/>.</param>
    /// <returns>The algorithm and message type attribute values.</returns>
    private (string Algorithm, string MessageType) GetMessageTags(
        ReadOnlyMemory<byte> message,
        CoseCountersignatureParameters? parameters
    )
    {
        var untaggedMessageType = parameters?.UntaggedMessageType;
        return ReadMessageTags(message, untaggedMessageType);
    }

    /// <summary>
    /// Reads the attribute values of a message: its body's algorithm, or its first signature's in a <c>COSE_Sign</c>
    /// message, and its type; <see cref="CoseMetrics.Other"/> for both when it can't be read.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="untaggedMessageType">The type of an untagged message, or <see langword="null"/>.</param>
    /// <returns>The algorithm and message type attribute values.</returns>
    private (string Algorithm, string MessageType) ReadMessageTags(
        ReadOnlyMemory<byte> message,
        CoseMessageType? untaggedMessageType
    )
    {
        ParsedCoseMessage parsed;
        try
        {
            parsed = CoseMessageReader.Read(message, untaggedMessageType, Options);
        }
        // A message that doesn't parse names no algorithm or type; the operation reports why.
        catch (Exception)
        {
            return (CoseMetrics.Other, CoseMetrics.Other);
        }

        var layer =
            parsed.MessageType == CoseMessageType.Sign && parsed.Signatures.Count > 0
                ? parsed.Signatures[0]
                : parsed.Body;
        var algorithm = CoseMetrics.GetHeaderAlgorithmTag(AlgorithmCatalog, layer.Protected);
        var messageType = CoseMetrics.GetMessageTypeTag(parsed.MessageType);
        return (algorithm, messageType);
    }
}
