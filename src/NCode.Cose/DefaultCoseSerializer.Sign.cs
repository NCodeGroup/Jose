// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Cose.Algorithms;
using NCode.Cose.Cbor;
using NCode.Cose.Keys;
using NCode.Cose.Messages;
using NCode.Jose.Algorithms;
using NCode.Jose.Certificates;
using NCode.Secrets.Keys;

namespace NCode.Cose;

internal partial class DefaultCoseSerializer
{
    /// <summary>
    /// Signs content as a <c>COSE_Sign1</c> message.
    /// </summary>
    /// <param name="content">The content.</param>
    /// <param name="credentials">The signing key and its signature algorithm.</param>
    /// <param name="parameters">The header parameters and the encoding choices.</param>
    /// <param name="cancellationToken">A token to cancel the signing.</param>
    /// <returns>The encoded message.</returns>
    private async ValueTask<byte[]> EncodeSign1MessageAsync(
        ReadOnlyMemory<byte> content,
        CoseCredentials credentials,
        CoseEncodingParameters parameters,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(parameters);
        EnsureNoPartialIv(parameters);

        var (algorithm, binding) = GetSigningAlgorithm(credentials, nameof(credentials));
        var callerHeaders = new CoseHeaderArgument(
            parameters.ProtectedHeaders,
            parameters.UnprotectedHeaders,
            nameof(parameters)
        );
        var (protectedHeaders, unprotectedHeaders) = BuildHeaders(
            callerHeaders,
            credentials.SecretKey,
            credentials.Algorithm.Identifier
        );
        AddCertificateHeaders(
            protectedHeaders,
            unprotectedHeaders,
            credentials.SecretKey,
            parameters.CertificateHeaders,
            nameof(parameters)
        );
        var protectedBytes = CborMapWriter.EncodeProtected(protectedHeaders);

        var structure = CoseStructures.Sign1(
            protectedBytes,
            parameters.ExternalAad.Span,
            content.Span
        );
        var signature = await SignAsync(
                algorithm,
                credentials.SecretKey,
                structure,
                cancellationToken
            )
            .ConfigureAwait(false);

        var carriedContent = CarriedContent(content.Span, parameters);
        return CoseMessageWriter.Sign1(
            parameters.OmitTag ? null : CoseTags.Sign1,
            protectedBytes,
            unprotectedHeaders,
            carriedContent,
            signature
        );
    }

    /// <summary>
    /// Signs content as a <c>COSE_Sign</c> message with one signature per signer.
    /// </summary>
    /// <param name="content">The content.</param>
    /// <param name="signers">The signers; at least one.</param>
    /// <param name="parameters">The header parameters and the encoding choices.</param>
    /// <param name="cancellationToken">A token to cancel the signing.</param>
    /// <returns>The encoded message.</returns>
    private async ValueTask<byte[]> EncodeSignMessageAsync(
        ReadOnlyMemory<byte> content,
        IReadOnlyList<CoseSigner> signers,
        CoseEncodingParameters parameters,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(signers);
        ArgumentNullException.ThrowIfNull(parameters);
        EnsureNoCertificateHeaders(parameters);
        EnsureNoPartialIv(parameters);

        if (signers.Count == 0)
            throw new ArgumentException(
                "A COSE_Sign message needs at least one signer.",
                nameof(signers)
            );

        if (signers.Count > Options.MaxSignatures)
            throw new ArgumentException(
                "A COSE_Sign message may carry no more signatures than the configured maximum.",
                nameof(signers)
            );

        var bodyHeaders = new CoseHeaderArgument(
            parameters.ProtectedHeaders,
            parameters.UnprotectedHeaders,
            nameof(parameters)
        );
        var (bodyProtectedHeaders, bodyUnprotectedHeaders) = BuildHeaders(bodyHeaders, null, null);
        var bodyProtected = CborMapWriter.EncodeProtected(bodyProtectedHeaders);

        var entries = new List<CoseLayerEntry>(signers.Count);
        foreach (var signer in signers)
        {
            ArgumentNullException.ThrowIfNull(signer);

            var credentials = signer.Credentials;
            var (algorithm, _) = GetSigningAlgorithm(credentials, nameof(signers));
            var signerHeaders = new CoseHeaderArgument(
                signer.ProtectedHeaders,
                signer.UnprotectedHeaders,
                nameof(signers)
            );
            var (protectedHeaders, unprotectedHeaders) = BuildHeaders(
                signerHeaders,
                credentials.SecretKey,
                credentials.Algorithm.Identifier
            );
            AddCertificateHeaders(
                protectedHeaders,
                unprotectedHeaders,
                credentials.SecretKey,
                signer.CertificateHeaders,
                nameof(signers)
            );
            var signatureProtected = CborMapWriter.EncodeProtected(protectedHeaders);
            var structure = CoseStructures.Signature(
                bodyProtected,
                signatureProtected,
                parameters.ExternalAad.Span,
                content.Span
            );
            var signature = await SignAsync(
                    algorithm,
                    credentials.SecretKey,
                    structure,
                    cancellationToken
                )
                .ConfigureAwait(false);
            var entry = new CoseLayerEntry(signatureProtected, unprotectedHeaders, signature);
            entries.Add(entry);
        }

        var carriedContent = CarriedContent(content.Span, parameters);
        return CoseMessageWriter.Sign(
            parameters.OmitTag ? null : CoseTags.Sign,
            bodyProtected,
            bodyUnprotectedHeaders,
            carriedContent,
            entries
        );
    }

    /// <summary>
    /// Verifies a signed or authenticated message and returns its content. The algorithm must be one the caller permits
    /// and must be protected, and the signature or authentication code must verify with one of the caller's keys.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the verifier accepts.</param>
    /// <returns>The verified message.</returns>
    private CoseVerifiedMessage VerifyMessage(
        ReadOnlyMemory<byte> message,
        CoseVerificationParameters parameters
    )
    {
        ArgumentNullException.ThrowIfNull(parameters);

        var parsed = ReadVerifiableMessage(message, parameters);
        return VerifyParsedMessage(parsed, parameters);
    }

    /// <summary>
    /// Checks the verifier's parameters and reads a message to verify.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the verifier accepts.</param>
    /// <returns>The parsed message.</returns>
    /// <exception cref="ArgumentException">A parameter is invalid.</exception>
    // See ADR-1739.
    private ParsedCoseMessage ReadVerifiableMessage(
        ReadOnlyMemory<byte> message,
        CoseVerificationParameters parameters
    )
    {
        if (parameters.ValidAlgorithms.Count == 0)
            throw new ArgumentException(
                "At least one valid algorithm must be named.",
                nameof(parameters)
            );

        if (parameters.ClockSkew < TimeSpan.Zero)
            throw new ArgumentException("The clock skew must not be negative.", nameof(parameters));

        X509AnchoredChain.ThrowIfUnsafe(parameters.CertificateChainPolicy, nameof(parameters));

        return CoseMessageReader.Read(message, parameters.UntaggedMessageType, Options);
    }

    /// <summary>
    /// Verifies a parsed signed or authenticated message with the synchronous path of its type.
    /// </summary>
    /// <param name="parsed">The parsed message.</param>
    /// <param name="parameters">What the verifier accepts.</param>
    /// <returns>The verified message.</returns>
    /// <exception cref="CoseException">The message is not a type that can be verified, or does not verify.</exception>
    // See ADR-1739.
    private CoseVerifiedMessage VerifyParsedMessage(
        ParsedCoseMessage parsed,
        CoseVerificationParameters parameters
    ) =>
        parsed.MessageType switch
        {
            CoseMessageType.Sign1 => VerifySign1(parsed, parameters),
            CoseMessageType.Sign => VerifySign(parsed, parameters),
            CoseMessageType.Mac0 => VerifyMac0(parsed, parameters),
            CoseMessageType.Mac => VerifyMac(parsed, parameters),
            _ => throw new CoseException(
                CoseFailureCodes.UnsupportedMessageType,
                "The message is not a type that can be verified."
            ),
        };

    private CoseVerifiedMessage VerifySign1(
        ParsedCoseMessage parsed,
        CoseVerificationParameters parameters
    )
    {
        var payload = ResolveContent(parsed, parameters.DetachedContent);
        CoseHeaderPolicy.EnsureCriticalUnderstood(
            parsed.Body.Protected,
            parameters.UnderstoodCriticalHeaders
        );
        var binding = CoseHeaderPolicy.ResolveLayerAlgorithm(
            parsed.Body,
            parameters.ValidAlgorithms,
            CoseAlgorithmKind.Signature,
            AlgorithmCatalog
        );

        var structure = CoseStructures.Sign1(
            parsed.Body.EffectiveProtected.Span,
            parameters.ExternalAad.Span,
            payload.Span
        );
        var candidates = SelectSignatureKeys(parsed.Body, binding, parameters);
        if (candidates.Count == 0)
            throw new CoseException(CoseFailureCodes.KeyNotFound, "No key can verify the message.");

        var key = FindVerifyingKey(binding, candidates, structure, parsed.Authenticator.Span)
            ?? throw new CoseException(
                CoseFailureCodes.InvalidSignature,
                "The signature does not verify."
            );

        return new CoseVerifiedMessage
        {
            MessageType = CoseMessageType.Sign1,
            Content = payload,
            ProtectedHeaders = parsed.Body.Protected,
            UnprotectedHeaders = parsed.Body.Unprotected,
            Algorithm = binding.Algorithm,
            Key = key,
        };
    }

    private CoseVerifiedMessage VerifySign(
        ParsedCoseMessage parsed,
        CoseVerificationParameters parameters
    )
    {
        var payload = ResolveContent(parsed, parameters.DetachedContent);
        CoseHeaderPolicy.EnsureCriticalUnderstood(
            parsed.Body.Protected,
            parameters.UnderstoodCriticalHeaders
        );

        var sawNotPermitted = false;
        var sawEligible = false;
        var sawCandidate = false;
        CoseException? certificateFailure = null;
        foreach (var signature in parsed.Signatures)
        {
            CoseHeaderPolicy.EnsureCriticalUnderstood(
                signature.Protected,
                parameters.UnderstoodCriticalHeaders
            );

            CoseAlgorithmBinding binding;
            try
            {
                binding = CoseHeaderPolicy.ResolveLayerAlgorithm(
                    signature,
                    parameters.ValidAlgorithms,
                    CoseAlgorithmKind.Signature,
                    AlgorithmCatalog
                );
            }
            catch (CoseException exception)
                when (exception.FailureCode
                        is CoseFailureCodes.AlgorithmNotPermitted
                            or CoseFailureCodes.UnsupportedAlgorithm
                )
            {
                sawNotPermitted |= exception.FailureCode == CoseFailureCodes.AlgorithmNotPermitted;
                continue;
            }

            sawEligible = true;
            var structure = CoseStructures.Signature(
                parsed.Body.EffectiveProtected.Span,
                signature.EffectiveProtected.Span,
                parameters.ExternalAad.Span,
                payload.Span
            );
            List<SecretKey> candidates;
            try
            {
                candidates = SelectSignatureKeys(signature, binding, parameters);
            }
            catch (CoseException exception)
            {
                // A signature whose certificates fail is skipped; see ADR-1654.
                certificateFailure ??= exception;
                continue;
            }

            sawCandidate |= candidates.Count > 0;
            if (FindVerifyingKey(binding, candidates, structure, signature.Third.Span) is { } key)
                return new CoseVerifiedMessage
                {
                    MessageType = CoseMessageType.Sign,
                    Content = payload,
                    ProtectedHeaders = parsed.Body.Protected,
                    UnprotectedHeaders = parsed.Body.Unprotected,
                    Algorithm = binding.Algorithm,
                    Key = key,
                    Signature = new CoseLayerHeaders
                    {
                        ProtectedHeaders = signature.Protected,
                        UnprotectedHeaders = signature.Unprotected,
                    },
                };
        }

        if (sawCandidate)
            throw new CoseException(
                CoseFailureCodes.InvalidSignature,
                "No signature of the message verifies."
            );

        if (certificateFailure is not null)
            throw certificateFailure;

        throw new CoseException(
            sawEligible ? CoseFailureCodes.KeyNotFound
                : sawNotPermitted ? CoseFailureCodes.AlgorithmNotPermitted
                : CoseFailureCodes.UnsupportedAlgorithm,
            "No signature of the message can be verified."
        );
    }

    /// <summary>
    /// Refuses a Base IV or a Partial IV on a message that carries no nonce.
    /// </summary>
    /// <param name="parameters">The encoding parameters.</param>
    /// <exception cref="ArgumentException">The encoding parameters give a Base IV or a Partial IV.</exception>
    // See ADR-1737 decision 3.
    private static void EnsureNoPartialIv(CoseEncodingParameters parameters)
    {
        if (parameters.BaseIv is not null || parameters.PartialIv is not null)
            throw new ArgumentException(
                "Only a COSE_Encrypt0 or COSE_Encrypt message carries a Partial IV.",
                nameof(parameters)
            );
    }

    private static ReadOnlyMemory<byte>? CarriedContent(
        ReadOnlySpan<byte> content,
        CoseEncodingParameters parameters
    )
    {
        if (parameters.DetachContent)
            return null;

        return content.ToArray();
    }

    /// <summary>
    /// Finds the registered COSE signature algorithm of signing credentials and checks that their key suits it.
    /// </summary>
    /// <param name="credentials">The signing key and its signature algorithm.</param>
    /// <param name="parameterName">The name of the caller's argument that carries <paramref name="credentials"/>.</param>
    /// <returns>The signature algorithm and its binding.</returns>
    /// <exception cref="ArgumentException">The algorithm is not a registered COSE signature algorithm, or the key does
    /// not suit it.</exception>
    private (SignatureAlgorithm Algorithm, CoseAlgorithmBinding Binding) GetSigningAlgorithm(
        CoseCredentials credentials,
        string parameterName
    )
    {
        if (
            !AlgorithmCatalog.TryGet(credentials.Algorithm.Identifier, out var binding)
            || binding.Algorithm.Kind != CoseAlgorithmKind.Signature
            || binding.JoseAlgorithm is not SignatureAlgorithm algorithm
        )
            throw new ArgumentException(
                "The algorithm is not a registered COSE signature algorithm.",
                parameterName
            );

        if (!algorithm.IsKeyCompatible(credentials.SecretKey))
            throw new ArgumentException(
                "The key does not suit the signature algorithm.",
                parameterName
            );

        return (algorithm, binding);
    }

    private static async ValueTask<byte[]> SignAsync(
        SignatureAlgorithm algorithm,
        SecretKey key,
        byte[] structure,
        CancellationToken cancellationToken
    )
    {
        var buffer = new byte[algorithm.GetSignatureSizeBytes(key.KeySizeBits)];
        var written = await algorithm
            .SignAsync(key, structure, buffer, cancellationToken)
            .ConfigureAwait(false);

        return buffer.AsSpan(0, written).ToArray();
    }

    /// <summary>
    /// Checks the header parameters a caller supplies for a layer and copies them into the buckets to write, with the
    /// algorithm in the protected bucket and the key's identifier in the unprotected one unless the caller set it.
    /// </summary>
    /// <param name="callerHeaders">The header parameters the caller supplies for the layer, with the name of the
    /// argument that carries them.</param>
    /// <param name="key">The key whose identifier the layer names, or <c>null</c>.</param>
    /// <param name="algorithm">The identifier of the layer's algorithm, or <c>null</c>.</param>
    /// <returns>The protected and unprotected buckets to write.</returns>
    /// <exception cref="ArgumentException">A header parameter is owned by the library or invalid.</exception>
    private (
        Dictionary<CoseLabel, CoseValue> Protected,
        Dictionary<CoseLabel, CoseValue> Unprotected
    ) BuildHeaders(CoseHeaderArgument callerHeaders, SecretKey? key, int? algorithm)
    {
        CoseHeaderPolicy.ValidateWrite(callerHeaders, Options.MaxNestingDepth);

        var protectedHeaders = new Dictionary<CoseLabel, CoseValue>(callerHeaders.ProtectedHeaders);
        var unprotectedHeaders = new Dictionary<CoseLabel, CoseValue>(
            callerHeaders.UnprotectedHeaders
        );
        if (algorithm is { } identifier)
            protectedHeaders[CoseHeaderLabels.Algorithm] = CoseValue.FromInt64(identifier);

        if (
            key?.KeyId is { Length: > 0 } keyId
            && !protectedHeaders.ContainsKey(CoseHeaderLabels.KeyId)
            && !unprotectedHeaders.ContainsKey(CoseHeaderLabels.KeyId)
        )
        {
            var keyIdBytes = CoseKeyIdentifiers.GetBytes(keyId);
            unprotectedHeaders[CoseHeaderLabels.KeyId] = CoseValue.FromByteString(keyIdBytes);
        }

        return (protectedHeaders, unprotectedHeaders);
    }

    private static ReadOnlyMemory<byte> ResolveContent(
        ParsedCoseMessage parsed,
        ReadOnlyMemory<byte>? detached
    )
    {
        if (parsed.Content is { } content)
        {
            return detached is null
                ? content
                : throw new CoseException(
                    CoseFailureCodes.DetachedContent,
                    "The message carries its content and the caller supplied detached content as well."
                );
        }

        return detached
            ?? throw new CoseException(
                CoseFailureCodes.DetachedContent,
                "The content of the message is detached and the caller supplied none."
            );
    }

    /// <summary>
    /// Selects the keys of the verification parameters that may serve a layer for a use.
    /// </summary>
    /// <param name="layer">The layer.</param>
    /// <param name="binding">The layer's algorithm.</param>
    /// <param name="parameters">What the verifier accepts.</param>
    /// <param name="use">The use of the key.</param>
    /// <returns>The candidate keys.</returns>
    private List<SecretKey> SelectKeys(
        ParsedCoseLayer layer,
        CoseAlgorithmBinding binding,
        CoseVerificationParameters parameters,
        string use
    ) => SelectKeys(layer, binding, parameters.Keys, use, parameters.ClockSkew);

    /// <summary>
    /// Selects the keys, from the given ones, that may serve a layer for a use at the current time.
    /// </summary>
    /// <param name="layer">The layer.</param>
    /// <param name="binding">The layer's algorithm.</param>
    /// <param name="keys">The keys the verifier trusts.</param>
    /// <param name="use">The use of the key.</param>
    /// <param name="clockSkew">The tolerance for the expiry of a key.</param>
    /// <returns>The candidate keys.</returns>
    private List<SecretKey> SelectKeys(
        ParsedCoseLayer layer,
        CoseAlgorithmBinding binding,
        IEnumerable<SecretKey> keys,
        string use,
        TimeSpan clockSkew
    ) =>
        SelectKeys(
            layer,
            binding.JoseAlgorithm.Name,
            key => binding.JoseAlgorithm is not KeyedAlgorithm keyed || keyed.IsKeyCompatible(key),
            keys,
            use,
            clockSkew
        );

    private List<SecretKey> SelectKeys(
        ParsedCoseLayer layer,
        string algorithmName,
        Func<SecretKey, bool> isCompatible,
        IEnumerable<SecretKey> keys,
        string use,
        TimeSpan clockSkew
    )
    {
        var now = TimeProvider.GetUtcNow();
        return CoseKeyCandidates.Select(
            keys,
            layer.KeyId,
            algorithmName,
            isCompatible,
            use,
            now,
            clockSkew
        );
    }

    private static SecretKey? FindVerifyingKey(
        CoseAlgorithmBinding binding,
        List<SecretKey> candidates,
        byte[] structure,
        ReadOnlySpan<byte> signature
    )
    {
        var algorithm = (SignatureAlgorithm)binding.JoseAlgorithm;
        foreach (var key in candidates)
        {
            try
            {
                if (algorithm.Verify(key, structure, signature))
                    return key;
            }
            catch (Exception exception)
                when (exception is ArgumentException or CryptographicException)
            {
                // A key that cannot verify is a key that did not verify.
            }
        }

        return null;
    }
}
