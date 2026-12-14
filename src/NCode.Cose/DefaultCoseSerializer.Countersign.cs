// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using NCode.Cose.Algorithms;
using NCode.Cose.Cbor;
using NCode.Cose.Messages;
using NCode.Jose.Algorithms;
using NCode.Secrets;

namespace NCode.Cose;

// RFC 9338 version 2 countersignatures; see ADR-1655.
internal partial class DefaultCoseSerializer
{
    /// <inheritdoc />
    public IReadOnlyList<CoseCountersignatureResult> VerifyCountersignatures(
        ReadOnlyMemory<byte> message,
        CoseCountersignatureParameters parameters
    ) => VerifyCountersignaturesMessage(message, parameters);

    /// <inheritdoc />
    public ValueTask<byte[]> CountersignAsync(
        ReadOnlyMemory<byte> message,
        CoseSigner countersigner,
        CoseCountersigningOptions options,
        CancellationToken cancellationToken
    ) => CountersignMessageAsync(message, countersigner, options, cancellationToken);

    /// <inheritdoc />
    public ValueTask<byte[]> CountersignAbbreviatedAsync(
        ReadOnlyMemory<byte> message,
        CoseCredentials credentials,
        CoseCountersigningOptions options,
        CancellationToken cancellationToken
    ) => CountersignAbbreviatedMessageAsync(message, credentials, options, cancellationToken);

    /// <summary>
    /// Adds an abbreviated countersignature to a layer of an encoded message.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="credentials">The countersigner's key and its signature algorithm.</param>
    /// <param name="options">The layer to counter, and what the countersignature covers besides the message.</param>
    /// <param name="cancellationToken">A token to cancel the countersigning.</param>
    /// <returns>The encoded message with the countersignature added.</returns>
    /// <exception cref="ArgumentException">The algorithm or key is unsuitable, the message lacks the target, the target
    /// already holds an abbreviated countersignature, or the message is at the maximum.</exception>
    /// <exception cref="CoseException">The message is malformed, or its detached content is missing or supplied
    /// twice.</exception>
    private async ValueTask<byte[]> CountersignAbbreviatedMessageAsync(
        ReadOnlyMemory<byte> message,
        CoseCredentials credentials,
        CoseCountersigningOptions options,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(options);

        var (algorithm, _) = GetSigningAlgorithm(credentials);
        var (parsed, chain) = ReadCountersignTarget(message, options);
        var layer = chain[^1];
        if (layer.Unprotected.ContainsKey(CoseHeaderLabels.Countersignature0))
            throw new ArgumentException(
                "The target already holds an abbreviated countersignature.",
                nameof(options)
            );

        var fields = GetCountersignedFields(parsed, options.Target, layer, options.DetachedContent);
        var structure = CoseStructures.Countersignature(
            true,
            fields.BodyProtected.Span,
            default,
            options.ExternalAad.Span,
            fields.Payload.Span,
            fields.OtherField
        );
        var signature = await SignAsync(
                algorithm,
                credentials.SecretKey,
                structure,
                cancellationToken
            )
            .ConfigureAwait(false);

        var bucket = new Dictionary<CoseLabel, CoseValue>(layer.Unprotected)
        {
            [CoseHeaderLabels.Countersignature0] = CoseValue.FromByteString(signature),
        };
        return WriteCountersigned(parsed, options.Target, chain, bucket);
    }

    /// <summary>
    /// Adds a full countersignature to a layer of an encoded message.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="countersigner">The countersigner's credentials and header parameters.</param>
    /// <param name="options">The layer to counter, and what the countersignature covers besides the message.</param>
    /// <param name="cancellationToken">A token to cancel the countersigning.</param>
    /// <returns>The encoded message with the countersignature added.</returns>
    /// <exception cref="ArgumentException">The algorithm or key is unsuitable, a header parameter is owned by the
    /// library or invalid, the message lacks the target, or the message is at the maximum.</exception>
    /// <exception cref="CoseException">The message is malformed, or its detached content is missing or supplied
    /// twice.</exception>
    private async ValueTask<byte[]> CountersignMessageAsync(
        ReadOnlyMemory<byte> message,
        CoseSigner countersigner,
        CoseCountersigningOptions options,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(countersigner);
        ArgumentNullException.ThrowIfNull(options);

        var credentials = countersigner.Credentials;
        var (algorithm, _) = GetSigningAlgorithm(credentials);
        var (protectedHeaders, unprotectedHeaders) = BuildHeaders(
            countersigner.ProtectedHeaders,
            countersigner.UnprotectedHeaders,
            credentials.SecretKey,
            credentials.Algorithm.Identifier
        );
        AddCertificateHeaders(
            protectedHeaders,
            unprotectedHeaders,
            credentials.SecretKey,
            countersigner.CertificateHeaders,
            nameof(countersigner)
        );
        var signProtected = CborMapWriter.EncodeProtected(protectedHeaders);

        var (parsed, chain) = ReadCountersignTarget(message, options);
        var layer = chain[^1];
        var fields = GetCountersignedFields(parsed, options.Target, layer, options.DetachedContent);
        var structure = CoseStructures.Countersignature(
            false,
            fields.BodyProtected.Span,
            signProtected,
            options.ExternalAad.Span,
            fields.Payload.Span,
            fields.OtherField
        );
        var signature = await SignAsync(
                algorithm,
                credentials.SecretKey,
                structure,
                cancellationToken
            )
            .ConfigureAwait(false);

        var existing = CoseCountersignatures.ReadFull(layer.Unprotected, Options);
        var entries = new List<CoseLayerEntry>(existing.Count + 1);
        foreach (var countersignature in existing)
        {
            var entry = CoseLayerEntry.From(countersignature);
            entries.Add(entry);
        }

        var newEntry = new CoseLayerEntry(signProtected, unprotectedHeaders, signature);
        entries.Add(newEntry);

        var bucket = new Dictionary<CoseLabel, CoseValue>(layer.Unprotected)
        {
            [CoseHeaderLabels.Countersignature] = CoseCountersignatures.WriteFull(entries),
        };
        return WriteCountersigned(parsed, options.Target, chain, bucket);
    }

    /// <summary>
    /// Reads a message and finds the layer a countersignature is to counter.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="options">The layer to counter.</param>
    /// <returns>The parsed message and the layers from the body or signature down to the target, which is the
    /// last.</returns>
    /// <exception cref="ArgumentException">The message is at the maximum, or lacks the target.</exception>
    /// <exception cref="CoseException">The message is malformed.</exception>
    private (ParsedCoseMessage Parsed, List<ParsedCoseLayer> Chain) ReadCountersignTarget(
        ReadOnlyMemory<byte> message,
        CoseCountersigningOptions options
    )
    {
        var parsed = CoseMessageReader.Read(message, options.UntaggedMessageType, Options);
        var count = CoseCountersignatures.Count(parsed, Options);
        if (count >= Options.MaxCountersignatures)
            throw new ArgumentException(
                "The message already carries the configured maximum of countersignatures.",
                nameof(message)
            );

        var target = options.Target;
        var layer = parsed.Body;
        if (target.SignatureIndex is { } signatureIndex)
        {
            if (
                parsed.MessageType != CoseMessageType.Sign
                || signatureIndex >= parsed.Signatures.Count
            )
                throw new ArgumentException(
                    "The message has no signature at the position the target names.",
                    nameof(options)
                );

            layer = parsed.Signatures[signatureIndex];
        }

        var chain = new List<ParsedCoseLayer> { layer };
        foreach (var index in target.CountersignatureIndexes)
        {
            var countersignatures = CoseCountersignatures.ReadFull(layer.Unprotected, Options);
            if (index >= countersignatures.Count)
                throw new ArgumentException(
                    "The message has no countersignature at the position the target names.",
                    nameof(options)
                );

            layer = countersignatures[index];
            chain.Add(layer);
        }

        return (parsed, chain);
    }

    /// <summary>
    /// Writes a message with a new unprotected bucket in its target layer, rewriting each full countersignature on the
    /// way down to it.
    /// </summary>
    /// <param name="parsed">The parsed message.</param>
    /// <param name="target">The layer whose bucket changes.</param>
    /// <param name="chain">The layers from the body or signature down to the target.</param>
    /// <param name="unprotected">The target's new unprotected bucket.</param>
    /// <returns>The encoded message.</returns>
    private byte[] WriteCountersigned(
        ParsedCoseMessage parsed,
        CoseCountersignatureTarget target,
        List<ParsedCoseLayer> chain,
        IReadOnlyDictionary<CoseLabel, CoseValue> unprotected
    )
    {
        var current = unprotected;
        for (var level = chain.Count - 1; level >= 1; level--)
        {
            var parent = chain[level - 1];
            var position = target.CountersignatureIndexes[level - 1];
            var siblings = CoseCountersignatures.ReadFull(parent.Unprotected, Options);
            var entries = new List<CoseLayerEntry>(siblings.Count);
            foreach (var sibling in siblings)
            {
                var entry = CoseLayerEntry.From(sibling);
                entries.Add(entry);
            }

            entries[position] = entries[position] with { UnprotectedHeaders = current };
            current = new Dictionary<CoseLabel, CoseValue>(parent.Unprotected)
            {
                [CoseHeaderLabels.Countersignature] = CoseCountersignatures.WriteFull(entries),
            };
        }

        return CoseMessageWriter.Rewrite(parsed, target.SignatureIndex, current);
    }

    /// <summary>
    /// Verifies each countersignature of a message and reports each as verified or failed.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the verifier accepts of the countersignatures.</param>
    /// <returns>One result per countersignature, and none when the message carries none.</returns>
    /// <exception cref="ArgumentException">A parameter is invalid.</exception>
    /// <exception cref="CoseException">The message is malformed, exceeds a limit, or its detached content is missing or
    /// supplied twice.</exception>
    private List<CoseCountersignatureResult> VerifyCountersignaturesMessage(
        ReadOnlyMemory<byte> message,
        CoseCountersignatureParameters parameters
    )
    {
        ArgumentNullException.ThrowIfNull(parameters);
        ArgumentNullException.ThrowIfNull(parameters.ValidAlgorithms);
        ArgumentNullException.ThrowIfNull(parameters.Keys);

        if (parameters.ValidAlgorithms.Count == 0)
            throw new ArgumentException(
                "At least one valid algorithm must be named.",
                nameof(parameters)
            );

        if (parameters.ClockSkew < TimeSpan.Zero)
            throw new ArgumentException("The clock skew must not be negative.", nameof(parameters));

        CoseCertificateChainPolicy.ThrowIfUnsafe(
            parameters.CertificateChainPolicy,
            nameof(parameters)
        );

        CoseAlgorithmBinding? abbreviatedBinding = null;
        if (parameters.AbbreviatedAlgorithm is { } identifier)
        {
            if (
                !AlgorithmCatalog.TryGet(identifier, out var found)
                || found.Algorithm.Kind != CoseAlgorithmKind.Signature
                || found.JoseAlgorithm is not SignatureAlgorithm
            )
                throw new ArgumentException(
                    "The abbreviated algorithm is not a registered COSE signature algorithm.",
                    nameof(parameters)
                );

            abbreviatedBinding = found;
        }

        var parsed = CoseMessageReader.Read(message, parameters.UntaggedMessageType, Options);
        var count = CoseCountersignatures.Count(parsed, Options);
        if (count > Options.MaxCountersignatures)
            throw new CoseException(
                CoseFailureCodes.LimitExceeded,
                "The message carries more countersignatures than the configured maximum."
            );

        var results = new List<CoseCountersignatureResult>(count);
        VerifyCountersignedLayer(
            parsed,
            CoseCountersignatureTarget.Message,
            parsed.Body,
            parameters,
            abbreviatedBinding,
            results
        );
        for (var index = 0; index < parsed.Signatures.Count; index++)
        {
            var target = CoseCountersignatureTarget.Signature(index);
            VerifyCountersignedLayer(
                parsed,
                target,
                parsed.Signatures[index],
                parameters,
                abbreviatedBinding,
                results
            );
        }

        return results;
    }

    /// <summary>
    /// Verifies the countersignatures of one layer, and then those of each of its full countersignatures.
    /// </summary>
    /// <param name="parsed">The parsed message.</param>
    /// <param name="target">The layer.</param>
    /// <param name="layer">The parsed layer.</param>
    /// <param name="parameters">What the verifier accepts of the countersignatures.</param>
    /// <param name="abbreviatedBinding">The algorithm of an abbreviated countersignature, or <c>null</c>.</param>
    /// <param name="results">The results so far, to which each countersignature adds its own.</param>
    private void VerifyCountersignedLayer(
        ParsedCoseMessage parsed,
        CoseCountersignatureTarget target,
        ParsedCoseLayer layer,
        CoseCountersignatureParameters parameters,
        CoseAlgorithmBinding? abbreviatedBinding,
        List<CoseCountersignatureResult> results
    )
    {
        var full = CoseCountersignatures.ReadFull(layer.Unprotected, Options);
        var abbreviated = CoseCountersignatures.ReadAbbreviated(layer.Unprotected);
        if (full.Count == 0 && abbreviated is null)
            return;

        var fields = GetCountersignedFields(parsed, target, layer, parameters.DetachedContent);
        for (var index = 0; index < full.Count; index++)
        {
            var countersignature = full[index];
            var result = VerifyFullCountersignature(
                target,
                index,
                countersignature,
                fields,
                parameters
            );
            results.Add(result);

            var nested = target.Countersignature(index);
            VerifyCountersignedLayer(
                parsed,
                nested,
                countersignature,
                parameters,
                abbreviatedBinding,
                results
            );
        }

        if (abbreviated is { } signature)
        {
            var result = VerifyAbbreviatedCountersignature(
                target,
                signature,
                fields,
                parameters,
                abbreviatedBinding
            );
            results.Add(result);
        }
    }

    /// <summary>
    /// Gets what a countersignature of a layer covers besides its own protected bucket and the external data
    /// (RFC 9338 §3.3).
    /// </summary>
    /// <param name="parsed">The parsed message.</param>
    /// <param name="target">The layer.</param>
    /// <param name="layer">The parsed layer.</param>
    /// <param name="detachedContent">The detached content the caller supplied, or <c>null</c>.</param>
    /// <returns>The layer's protected bucket, its payload and, for a message body that has one, the signature or the
    /// authentication code.</returns>
    /// <exception cref="CoseException">The content of the message body is detached and missing, or supplied twice.
    /// </exception>
    private static (
        ReadOnlyMemory<byte> BodyProtected,
        ReadOnlyMemory<byte> Payload,
        ReadOnlyMemory<byte>? OtherField
    ) GetCountersignedFields(
        ParsedCoseMessage parsed,
        CoseCountersignatureTarget target,
        ParsedCoseLayer layer,
        ReadOnlyMemory<byte>? detachedContent
    )
    {
        if (target.SignatureIndex is not null || target.CountersignatureIndexes.Count != 0)
            return (layer.EffectiveProtected, layer.Third, null);

        var payload = ResolveContent(parsed, detachedContent);
        switch (parsed.MessageType)
        {
            case CoseMessageType.Sign1:
            case CoseMessageType.Mac0:
            case CoseMessageType.Mac:
                return (parsed.Body.EffectiveProtected, payload, parsed.Authenticator);
            default:
                return (parsed.Body.EffectiveProtected, payload, null);
        }
    }

    /// <summary>
    /// Verifies one full countersignature.
    /// </summary>
    /// <param name="target">The layer it counters.</param>
    /// <param name="index">Its position in the layer's countersignature parameter.</param>
    /// <param name="countersignature">The parsed countersignature.</param>
    /// <param name="fields">What the layer contributes to the structure.</param>
    /// <param name="parameters">What the verifier accepts of the countersignatures.</param>
    /// <returns>The result.</returns>
    private CoseCountersignatureResult VerifyFullCountersignature(
        CoseCountersignatureTarget target,
        int index,
        ParsedCoseLayer countersignature,
        (
            ReadOnlyMemory<byte> BodyProtected,
            ReadOnlyMemory<byte> Payload,
            ReadOnlyMemory<byte>? OtherField
        ) fields,
        CoseCountersignatureParameters parameters
    )
    {
        var headers = new CoseLayerHeaders
        {
            ProtectedHeaders = countersignature.Protected,
            UnprotectedHeaders = countersignature.Unprotected,
        };

        try
        {
            CoseHeaderPolicy.EnsureCriticalUnderstood(
                countersignature.Protected,
                parameters.UnderstoodCriticalHeaders
            );
            var binding = CoseHeaderPolicy.ResolveLayerAlgorithm(
                countersignature,
                parameters.ValidAlgorithms,
                CoseAlgorithmKind.Signature,
                AlgorithmCatalog
            );

            var structure = CoseStructures.Countersignature(
                false,
                fields.BodyProtected.Span,
                countersignature.EffectiveProtected.Span,
                parameters.ExternalAad.Span,
                fields.Payload.Span,
                fields.OtherField
            );
            var candidates = SelectSignatureKeys(
                countersignature,
                binding,
                parameters.CertificateChainPolicy,
                parameters.Keys,
                parameters.ClockSkew
            );
            if (candidates.Count == 0)
                return Failed(target, index, headers, CoseFailureCodes.KeyNotFound);

            var key = FindVerifyingKey(binding, candidates, structure, countersignature.Third.Span);
            if (key is null)
                return Failed(target, index, headers, CoseFailureCodes.InvalidSignature);

            return new CoseCountersignatureResult
            {
                Target = target,
                Index = index,
                IsAbbreviated = false,
                Headers = headers,
                Algorithm = binding.Algorithm,
                Key = key,
            };
        }
        catch (CoseException exception)
        {
            return Failed(target, index, headers, exception.FailureCode);
        }
    }

    /// <summary>
    /// Verifies the abbreviated countersignature of a layer.
    /// </summary>
    /// <param name="target">The layer it counters.</param>
    /// <param name="signature">The signature.</param>
    /// <param name="fields">What the layer contributes to the structure.</param>
    /// <param name="parameters">What the verifier accepts of the countersignatures.</param>
    /// <param name="binding">The algorithm the caller names for an abbreviated countersignature, or <c>null</c>.</param>
    /// <returns>The result.</returns>
    private CoseCountersignatureResult VerifyAbbreviatedCountersignature(
        CoseCountersignatureTarget target,
        ReadOnlyMemory<byte> signature,
        (
            ReadOnlyMemory<byte> BodyProtected,
            ReadOnlyMemory<byte> Payload,
            ReadOnlyMemory<byte>? OtherField
        ) fields,
        CoseCountersignatureParameters parameters,
        CoseAlgorithmBinding? binding
    )
    {
        if (binding is null)
            return Failed(target, 0, null, CoseFailureCodes.AlgorithmNotPermitted);

        try
        {
            var structure = CoseStructures.Countersignature(
                true,
                fields.BodyProtected.Span,
                default,
                parameters.ExternalAad.Span,
                fields.Payload.Span,
                fields.OtherField
            );
            var layer = new ParsedCoseLayer
            {
                ProtectedBytes = default,
                Protected = FrozenDictionary<CoseLabel, CoseValue>.Empty,
                Unprotected = FrozenDictionary<CoseLabel, CoseValue>.Empty,
            };
            var candidates = SelectKeys(
                layer,
                binding,
                parameters.Keys,
                SecretKeyUses.Signature,
                parameters.ClockSkew
            );
            if (candidates.Count == 0)
                return Failed(target, 0, null, CoseFailureCodes.KeyNotFound);

            var key = FindVerifyingKey(binding, candidates, structure, signature.Span);
            if (key is null)
                return Failed(target, 0, null, CoseFailureCodes.InvalidSignature);

            return new CoseCountersignatureResult
            {
                Target = target,
                Index = 0,
                IsAbbreviated = true,
                Algorithm = binding.Algorithm,
                Key = key,
            };
        }
        catch (CoseException exception)
        {
            return Failed(target, 0, null, exception.FailureCode);
        }
    }

    private static CoseCountersignatureResult Failed(
        CoseCountersignatureTarget target,
        int index,
        CoseLayerHeaders? headers,
        string failureCode
    ) =>
        new()
        {
            Target = target,
            Index = index,
            IsAbbreviated = headers is null,
            Headers = headers,
            FailureCode = failureCode,
        };
}
