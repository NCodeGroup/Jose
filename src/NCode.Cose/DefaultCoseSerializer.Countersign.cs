// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using NCode.Cose.Algorithms;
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
