// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using NCode.Cose.Algorithms;
using NCode.Cose.Cbor;
using NCode.Cose.Messages;
using NCode.Jose.Algorithms;
using NCode.Jose.Certificates;
using NCode.Secrets;

namespace NCode.Cose;

// RFC 9338 version 2 countersignatures; see ADR-1655.
internal partial class DefaultCoseSerializer
{
    /// <summary>
    /// Adds an abbreviated countersignature to a layer of an encoded message.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="credentials">The countersigner's key and its signature algorithm.</param>
    /// <param name="parameters">The layer to counter, and what the countersignature covers besides the message.</param>
    /// <param name="cancellationToken">A token to cancel the countersigning.</param>
    /// <returns>The encoded message with the countersignature added.</returns>
    /// <exception cref="ArgumentException">The algorithm or key is unsuitable, the message lacks the target, the target
    /// already holds an abbreviated countersignature, or the message is at the maximum.</exception>
    /// <exception cref="CoseException">The message is malformed, or its detached content is missing or supplied
    /// twice.</exception>
    private async ValueTask<byte[]> CountersignAbbreviatedMessageAsync(
        ReadOnlyMemory<byte> message,
        CoseCredentials credentials,
        CoseCountersigningParameters parameters,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(parameters);

        var (algorithm, _) = GetSigningAlgorithm(credentials, nameof(credentials));
        var (parsed, chain) = ReadCountersignTarget(message, parameters);
        var layer = chain[^1];
        if (layer.Unprotected.ContainsKey(CoseHeaderLabels.Countersignature0))
            throw new ArgumentException(
                "The target already holds an abbreviated countersignature.",
                nameof(parameters)
            );

        var countered = GetCountersignedLayer(
            parsed,
            parameters.Target,
            layer,
            parameters.DetachedContent
        );
        var structure = CoseStructures.AbbreviatedCountersignature(
            countered,
            parameters.ExternalAad.Span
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
        return WriteCountersigned(parsed, parameters.Target, chain, bucket);
    }

    /// <summary>
    /// Adds a full countersignature to a layer of an encoded message.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="countersigner">The countersigner's credentials and header parameters.</param>
    /// <param name="parameters">The layer to counter, and what the countersignature covers besides the message.</param>
    /// <param name="cancellationToken">A token to cancel the countersigning.</param>
    /// <returns>The encoded message with the countersignature added.</returns>
    /// <exception cref="ArgumentException">The algorithm or key is unsuitable, a header parameter is owned by the
    /// library or invalid, the message lacks the target, or the message is at the maximum.</exception>
    /// <exception cref="CoseException">The message is malformed, or its detached content is missing or supplied
    /// twice.</exception>
    private async ValueTask<byte[]> CountersignMessageAsync(
        ReadOnlyMemory<byte> message,
        CoseSigner countersigner,
        CoseCountersigningParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var created = await CreateFullCountersignatureAsync(
                message,
                countersigner,
                parameters,
                cancellationToken
            )
            .ConfigureAwait(false);
        return AppendFullCountersignature(
            created.Parsed,
            parameters.Target,
            created.Chain,
            created.Entry
        );
    }

    /// <summary>
    /// Creates a full countersignature of a layer of an encoded message and returns it alone, as a standalone
    /// countersignature under CBOR tag 19.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="countersigner">The countersigner's credentials and header parameters.</param>
    /// <param name="parameters">The layer to counter, and what the countersignature covers besides the message.</param>
    /// <param name="cancellationToken">A token to cancel the countersigning.</param>
    /// <returns>The encoded standalone countersignature.</returns>
    /// <exception cref="ArgumentException">The algorithm or key is unsuitable, a header parameter is owned by the
    /// library or invalid, the message lacks the target, or the message is at the maximum.</exception>
    /// <exception cref="CoseException">The message is malformed, or its detached content is missing or supplied
    /// twice.</exception>
    // See ADR-1670 decision 1.
    private async ValueTask<byte[]> CountersignStandaloneMessageAsync(
        ReadOnlyMemory<byte> message,
        CoseSigner countersigner,
        CoseCountersigningParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var created = await CreateFullCountersignatureAsync(
                message,
                countersigner,
                parameters,
                cancellationToken
            )
            .ConfigureAwait(false);
        return CoseCountersignatures.WriteStandalone(created.Entry);
    }

    /// <summary>
    /// Reads a message, finds the layer to counter and signs a full countersignature of it.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="countersigner">The countersigner's credentials and header parameters.</param>
    /// <param name="parameters">The layer to counter, and what the countersignature covers besides the message.</param>
    /// <param name="cancellationToken">A token to cancel the countersigning.</param>
    /// <returns>The parsed message, the layers from the body or signature down to the target, and the
    /// countersignature.</returns>
    /// <exception cref="ArgumentException">The algorithm or key is unsuitable, a header parameter is owned by the
    /// library or invalid, the message lacks the target, or the message is at the maximum.</exception>
    /// <exception cref="CoseException">The message is malformed, or its detached content is missing or supplied
    /// twice.</exception>
    private async ValueTask<(
        ParsedCoseMessage Parsed,
        IReadOnlyList<ParsedCoseLayer> Chain,
        CoseLayerEntry Entry
    )> CreateFullCountersignatureAsync(
        ReadOnlyMemory<byte> message,
        CoseSigner countersigner,
        CoseCountersigningParameters parameters,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(countersigner);
        ArgumentNullException.ThrowIfNull(parameters);

        var credentials = countersigner.Credentials;
        var (algorithm, _) = GetSigningAlgorithm(credentials, nameof(countersigner));
        var countersignerHeaders = new CoseHeaderArgument(
            countersigner.ProtectedHeaders,
            countersigner.UnprotectedHeaders,
            nameof(countersigner)
        );
        var (protectedHeaders, unprotectedHeaders) = BuildHeaders(
            countersignerHeaders,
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

        var (parsed, chain) = ReadCountersignTarget(message, parameters);
        var layer = chain[^1];
        var countered = GetCountersignedLayer(
            parsed,
            parameters.Target,
            layer,
            parameters.DetachedContent
        );
        var structure = CoseStructures.Countersignature(
            countered,
            signProtected,
            parameters.ExternalAad.Span
        );
        var signature = await SignAsync(
                algorithm,
                credentials.SecretKey,
                structure,
                cancellationToken
            )
            .ConfigureAwait(false);

        var entry = new CoseLayerEntry(signProtected, unprotectedHeaders, signature);
        return (parsed, chain, entry);
    }

    /// <summary>
    /// Adds a full countersignature to the label 11 entries of a target layer and writes the message.
    /// </summary>
    /// <param name="parsed">The parsed message.</param>
    /// <param name="target">The layer the countersignature counters.</param>
    /// <param name="chain">The layers from the body or signature down to the target.</param>
    /// <param name="entry">The countersignature's protected bucket, unprotected bucket and signature.</param>
    /// <returns>The encoded message with the countersignature added.</returns>
    private byte[] AppendFullCountersignature(
        ParsedCoseMessage parsed,
        CoseCountersignatureTarget target,
        IReadOnlyList<ParsedCoseLayer> chain,
        CoseLayerEntry entry
    )
    {
        var layer = chain[^1];
        var existing = CoseCountersignatures.ReadFull(layer.Unprotected, Options);
        var entries = new List<CoseLayerEntry>(existing.Count + 1);
        foreach (var countersignature in existing)
        {
            var existingEntry = CoseLayerEntry.From(countersignature);
            entries.Add(existingEntry);
        }

        entries.Add(entry);

        var bucket = new Dictionary<CoseLabel, CoseValue>(layer.Unprotected)
        {
            [CoseHeaderLabels.Countersignature] = CoseCountersignatures.WriteFull(entries),
        };
        return WriteCountersigned(parsed, target, chain, bucket);
    }

    /// <inheritdoc />
    // Attaching signs and verifies nothing, so it records no telemetry; see ADR-1670 decisions 3 and 6.
    public byte[] AttachCountersignature(
        ReadOnlyMemory<byte> message,
        ReadOnlyMemory<byte> countersignature,
        CoseCountersignatureTarget target,
        CoseMessageType? untaggedMessageType
    )
    {
        ArgumentNullException.ThrowIfNull(target);

        var parsed = ReadBelowCountersignatureLimit(message, untaggedMessageType);
        var chain = FindCountersignTarget(parsed, target, nameof(target));
        var layer = CoseCountersignatures.ReadStandalone(countersignature, Options);
        var entry = CoseLayerEntry.From(layer);
        return AppendFullCountersignature(parsed, target, chain, entry);
    }

    /// <summary>
    /// Reads a message and finds the layer that the countersigning parameters name.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">The layer to counter, and the type to assume when the message carries no tag.</param>
    /// <returns>The parsed message and the layers from the body or signature down to the target, which is the
    /// last.</returns>
    /// <exception cref="ArgumentException">The message is at the maximum, or lacks the target.</exception>
    /// <exception cref="CoseException">The message is malformed.</exception>
    private (ParsedCoseMessage Parsed, IReadOnlyList<ParsedCoseLayer> Chain) ReadCountersignTarget(
        ReadOnlyMemory<byte> message,
        CoseCountersigningParameters parameters
    )
    {
        var parsed = ReadBelowCountersignatureLimit(message, parameters.UntaggedMessageType);
        var chain = FindCountersignTarget(parsed, parameters.Target, nameof(parameters));
        return (parsed, chain);
    }

    /// <summary>
    /// Reads a message that a countersignature is to be added to, and refuses it when it is at the maximum.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="untaggedMessageType">The type to assume when the message carries no tag.</param>
    /// <returns>The parsed message.</returns>
    /// <exception cref="ArgumentException">The message already carries the configured maximum of
    /// countersignatures.</exception>
    /// <exception cref="CoseException">The message is malformed.</exception>
    private ParsedCoseMessage ReadBelowCountersignatureLimit(
        ReadOnlyMemory<byte> message,
        CoseMessageType? untaggedMessageType
    )
    {
        var parsed = CoseMessageReader.Read(message, untaggedMessageType, Options);
        var count = CoseCountersignatures.Count(parsed, Options);
        if (count >= Options.MaxCountersignatures)
            throw new ArgumentException(
                "The message already carries the configured maximum of countersignatures.",
                nameof(message)
            );

        return parsed;
    }

    /// <summary>
    /// Finds the layer a countersignature counters in a parsed message.
    /// </summary>
    /// <param name="parsed">The parsed message.</param>
    /// <param name="target">The layer to find.</param>
    /// <param name="parameterName">The name of the argument that carries the target, which a failure reports.</param>
    /// <returns>The layers from the body or signature down to the target, which is the last.</returns>
    /// <exception cref="ArgumentException">The message lacks the target.</exception>
    private List<ParsedCoseLayer> FindCountersignTarget(
        ParsedCoseMessage parsed,
        CoseCountersignatureTarget target,
        string parameterName
    )
    {
        var layer = parsed.Body;
        if (target.SignatureIndex is { } signatureIndex)
        {
            if (
                parsed.MessageType != CoseMessageType.Sign
                || signatureIndex >= parsed.Signatures.Count
            )
                throw new ArgumentException(
                    "The message has no signature at the position the target names.",
                    parameterName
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
                    parameterName
                );

            layer = countersignatures[index];
            chain.Add(layer);
        }

        return chain;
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
        IReadOnlyList<ParsedCoseLayer> chain,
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
        var abbreviatedBinding = CheckCountersignatureParameters(parameters);
        var (parsed, count) = ReadCountersignedMessage(message, parameters);

        var verification = new CoseCountersignatureVerification
        {
            Parsed = parsed,
            Parameters = parameters,
            AbbreviatedBinding = abbreviatedBinding,
            Results = new List<CoseCountersignatureResult>(count),
        };
        VerifyCountersignedLayer(verification, CoseCountersignatureTarget.Message, parsed.Body);
        for (var index = 0; index < parsed.Signatures.Count; index++)
        {
            var target = CoseCountersignatureTarget.Signature(index);
            VerifyCountersignedLayer(verification, target, parsed.Signatures[index]);
        }

        return verification.Results;
    }

    /// <summary>
    /// Checks the parameters of a countersignature verification and resolves the abbreviated algorithm.
    /// </summary>
    /// <param name="parameters">What the verifier accepts of the countersignatures.</param>
    /// <returns>The binding of the abbreviated algorithm, or <c>null</c> when the parameters name none.</returns>
    /// <exception cref="ArgumentException">A parameter is invalid.</exception>
    private CoseAlgorithmBinding? CheckCountersignatureParameters(
        CoseCountersignatureParameters parameters
    )
    {
        ArgumentNullException.ThrowIfNull(parameters);

        if (parameters.ValidAlgorithms.Count == 0)
            throw new ArgumentException(
                "At least one valid algorithm must be named.",
                nameof(parameters)
            );

        if (parameters.ClockSkew < TimeSpan.Zero)
            throw new ArgumentException("The clock skew must not be negative.", nameof(parameters));

        X509AnchoredChain.ThrowIfUnsafe(parameters.CertificateChainPolicy, nameof(parameters));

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

        return abbreviatedBinding;
    }

    /// <summary>
    /// Reads a message whose countersignatures are verified and checks its countersignature count against the limit.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the verifier accepts of the countersignatures.</param>
    /// <returns>The parsed message and the number of its countersignatures.</returns>
    /// <exception cref="CoseException">The message is malformed or carries more countersignatures than the configured
    /// maximum.</exception>
    private (ParsedCoseMessage Parsed, int Count) ReadCountersignedMessage(
        ReadOnlyMemory<byte> message,
        CoseCountersignatureParameters parameters
    )
    {
        var parsed = CoseMessageReader.Read(message, parameters.UntaggedMessageType, Options);
        var count = CoseCountersignatures.Count(parsed, Options);
        if (count > Options.MaxCountersignatures)
            throw new CoseException(
                CoseFailureCodes.LimitExceeded,
                "The message carries more countersignatures than the configured maximum."
            );

        return (parsed, count);
    }

    /// <summary>
    /// Verifies a standalone countersignature against the layer of a message that the verifier names.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="countersignature">The encoded standalone countersignature.</param>
    /// <param name="target">The layer the countersignature counters.</param>
    /// <param name="parameters">What the verifier accepts of the countersignature.</param>
    /// <returns>The result, at index 0.</returns>
    /// <exception cref="ArgumentException">A parameter is invalid, or the message lacks the target.</exception>
    /// <exception cref="CoseException">The message or the countersignature is malformed or exceeds a limit, or the
    /// content of the message is detached and missing, or supplied twice.</exception>
    // See ADR-1670 decision 2.
    private CoseCountersignatureResult VerifyStandaloneCountersignatureMessage(
        ReadOnlyMemory<byte> message,
        ReadOnlyMemory<byte> countersignature,
        CoseCountersignatureTarget target,
        CoseCountersignatureParameters parameters
    )
    {
        var abbreviatedBinding = CheckCountersignatureParameters(parameters);
        ArgumentNullException.ThrowIfNull(target);

        var (parsed, _) = ReadCountersignedMessage(message, parameters);
        var chain = FindCountersignTarget(parsed, target, nameof(target));
        var layer = CoseCountersignatures.ReadStandalone(countersignature, Options);
        var countered = GetCountersignedLayer(
            parsed,
            target,
            chain[^1],
            parameters.DetachedContent
        );
        var verification = new CoseCountersignatureVerification
        {
            Parsed = parsed,
            Parameters = parameters,
            AbbreviatedBinding = abbreviatedBinding,
            Results = [],
        };
        return VerifyFullCountersignature(verification, countered, 0, layer);
    }

    /// <summary>
    /// Verifies the countersignatures of one layer, and then those of each of its full countersignatures, adding each
    /// result to the verification's.
    /// </summary>
    /// <param name="verification">The verification the results belong to.</param>
    /// <param name="target">The layer.</param>
    /// <param name="layer">The parsed layer.</param>
    private void VerifyCountersignedLayer(
        CoseCountersignatureVerification verification,
        CoseCountersignatureTarget target,
        ParsedCoseLayer layer
    )
    {
        var full = CoseCountersignatures.ReadFull(layer.Unprotected, Options);
        var abbreviated = CoseCountersignatures.ReadAbbreviated(layer.Unprotected);
        if (full.Count == 0 && abbreviated is null)
            return;

        var countered = GetCountersignedLayer(
            verification.Parsed,
            target,
            layer,
            verification.Parameters.DetachedContent
        );
        for (var index = 0; index < full.Count; index++)
        {
            var countersignature = full[index];
            var result = VerifyFullCountersignature(
                verification,
                countered,
                index,
                countersignature
            );
            verification.Results.Add(result);

            var nested = target.Countersignature(index);
            VerifyCountersignedLayer(verification, nested, countersignature);
        }

        if (abbreviated is { } signature)
        {
            var result = VerifyAbbreviatedCountersignature(verification, countered, signature);
            verification.Results.Add(result);
        }
    }

    /// <summary>
    /// Gets a layer as its countersignatures cover it besides their own protected bucket and the external data
    /// (RFC 9338 §3.3).
    /// </summary>
    /// <param name="parsed">The parsed message.</param>
    /// <param name="target">The layer.</param>
    /// <param name="layer">The parsed layer.</param>
    /// <param name="detachedContent">The detached content the caller supplied, or <c>null</c>.</param>
    /// <returns>The layer's name, its protected bucket, its payload and, for a message body that has one, the signature
    /// or the authentication code.</returns>
    /// <exception cref="CoseException">The content of the message body is detached and missing, or supplied twice.
    /// </exception>
    private static CoseCountersignedLayer GetCountersignedLayer(
        ParsedCoseMessage parsed,
        CoseCountersignatureTarget target,
        ParsedCoseLayer layer,
        ReadOnlyMemory<byte>? detachedContent
    )
    {
        if (target.SignatureIndex is not null || !target.CountersignatureIndexes.IsEmpty)
            return new CoseCountersignedLayer(target, layer.EffectiveProtected, layer.Third, null);

        var payload = ResolveContent(parsed, detachedContent);
        var bodyProtected = parsed.Body.EffectiveProtected;
        switch (parsed.MessageType)
        {
            case CoseMessageType.Sign1:
            case CoseMessageType.Mac0:
            case CoseMessageType.Mac:
                return new CoseCountersignedLayer(
                    target,
                    bodyProtected,
                    payload,
                    parsed.Authenticator
                );
            default:
                return new CoseCountersignedLayer(target, bodyProtected, payload, null);
        }
    }

    /// <summary>
    /// Verifies one full countersignature.
    /// </summary>
    /// <param name="verification">The verification, which gives what the verifier accepts.</param>
    /// <param name="countered">The layer it counters.</param>
    /// <param name="index">Its position in the layer's countersignature parameter.</param>
    /// <param name="countersignature">The parsed countersignature.</param>
    /// <returns>The result.</returns>
    private CoseCountersignatureResult VerifyFullCountersignature(
        CoseCountersignatureVerification verification,
        CoseCountersignedLayer countered,
        int index,
        ParsedCoseLayer countersignature
    )
    {
        var parameters = verification.Parameters;
        var target = countered.Target;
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
                countered,
                countersignature.EffectiveProtected.Span,
                parameters.ExternalAad.Span
            );
            var candidates = SelectSignatureKeys(
                countersignature,
                binding,
                parameters.CertificateChainPolicy,
                parameters.Keys,
                parameters.ClockSkew
            );
            if (candidates.Count == 0)
                return Failed(
                    target,
                    index,
                    headers,
                    CoseFailureCodes.KeyNotFound,
                    "No key can verify the countersignature."
                );

            var key = FindVerifyingKey(binding, candidates, structure, countersignature.Third.Span);
            if (key is null)
                return Failed(
                    target,
                    index,
                    headers,
                    CoseFailureCodes.InvalidSignature,
                    "The countersignature does not verify."
                );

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
            return Failed(target, index, headers, exception.FailureCode, exception.Message);
        }
    }

    /// <summary>
    /// Verifies the abbreviated countersignature of a layer.
    /// </summary>
    /// <param name="verification">The verification, which gives what the verifier accepts and the algorithm it names
    /// for an abbreviated countersignature.</param>
    /// <param name="countered">The layer it counters.</param>
    /// <param name="signature">The signature.</param>
    /// <returns>The result.</returns>
    private CoseCountersignatureResult VerifyAbbreviatedCountersignature(
        CoseCountersignatureVerification verification,
        CoseCountersignedLayer countered,
        ReadOnlyMemory<byte> signature
    )
    {
        var target = countered.Target;
        if (verification.AbbreviatedBinding is not { } binding)
            return Failed(
                target,
                0,
                null,
                CoseFailureCodes.AlgorithmNotPermitted,
                "The algorithm of the abbreviated countersignature is not permitted."
            );

        var parameters = verification.Parameters;
        try
        {
            var structure = CoseStructures.AbbreviatedCountersignature(
                countered,
                parameters.ExternalAad.Span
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
                return Failed(
                    target,
                    0,
                    null,
                    CoseFailureCodes.KeyNotFound,
                    "No key can verify the countersignature."
                );

            var key = FindVerifyingKey(binding, candidates, structure, signature.Span);
            if (key is null)
                return Failed(
                    target,
                    0,
                    null,
                    CoseFailureCodes.InvalidSignature,
                    "The countersignature does not verify."
                );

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
            return Failed(target, 0, null, exception.FailureCode, exception.Message);
        }
    }

    /// <summary>
    /// Builds the result of a countersignature that failed.
    /// </summary>
    /// <param name="target">The layer the countersignature counters.</param>
    /// <param name="index">The position of the countersignature in its layer.</param>
    /// <param name="headers">The buckets of a full countersignature, or <c>null</c> when it is abbreviated.</param>
    /// <param name="failureCode">The <see cref="CoseFailureCodes"/> code that says why it failed.</param>
    /// <param name="failureReason">The message that says why it failed.</param>
    /// <returns>The failed result.</returns>
    private static CoseCountersignatureResult Failed(
        CoseCountersignatureTarget target,
        int index,
        CoseLayerHeaders? headers,
        string failureCode,
        string failureReason
    ) =>
        new()
        {
            Target = target,
            Index = index,
            IsAbbreviated = headers is null,
            Headers = headers,
            FailureCode = failureCode,
            FailureReason = failureReason,
        };
}
