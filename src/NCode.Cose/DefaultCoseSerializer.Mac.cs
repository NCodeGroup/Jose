// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Cose.Algorithms;
using NCode.Cose.Cbor;
using NCode.Cose.Keys;
using NCode.Cose.Messages;
using NCode.Jose.Algorithms;
using NCode.Secrets;
using NCode.Secrets.Keys;

namespace NCode.Cose;

internal partial class DefaultCoseSerializer
{
    /// <summary>
    /// Authenticates content as a <c>COSE_Mac0</c> message with a key the recipient already knows.
    /// </summary>
    /// <param name="content">The content.</param>
    /// <param name="credentials">The symmetric key and its message authentication code algorithm.</param>
    /// <param name="parameters">The header parameters and the encoding choices.</param>
    /// <returns>The encoded message.</returns>
    private byte[] EncodeMac0Message(
        ReadOnlySpan<byte> content,
        CoseCredentials credentials,
        CoseEncodingParameters parameters
    )
    {
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(parameters);
        EnsureNoCertificateHeaders(parameters);
        EnsureNoPartialIv(parameters);

        var binding = GetMacBinding(credentials.Algorithm, nameof(credentials));
        if (
            credentials.SecretKey is not SymmetricSecretKey
            || !((SignatureAlgorithm)binding.JoseAlgorithm).IsKeyCompatible(credentials.SecretKey)
        )
            throw new ArgumentException(
                "The key does not suit the message authentication code algorithm.",
                nameof(credentials)
            );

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
        var protectedBytes = CborMapWriter.EncodeProtected(protectedHeaders);
        var structure = CoseStructures.Mac(
            "MAC0",
            protectedBytes,
            parameters.ExternalAad.Span,
            content
        );

        var carriedContent = CarriedContent(content, parameters);
        var tag = ComputeTag(binding, credentials.SecretKey, structure);
        return CoseMessageWriter.Mac0(
            parameters.OmitTag ? null : CoseTags.Mac0,
            protectedBytes,
            unprotectedHeaders,
            carriedContent,
            tag
        );
    }

    /// <summary>
    /// Authenticates content as a <c>COSE_Mac</c> message whose key reaches the recipients directly or wrapped.
    /// </summary>
    /// <param name="content">The content.</param>
    /// <param name="recipients">The message authentication code algorithm and the recipients.</param>
    /// <param name="parameters">The header parameters and the encoding choices.</param>
    /// <returns>The encoded message.</returns>
    private byte[] EncodeMacMessage(
        ReadOnlySpan<byte> content,
        CoseRecipients recipients,
        CoseEncodingParameters parameters
    )
    {
        ArgumentNullException.ThrowIfNull(recipients);
        ArgumentNullException.ThrowIfNull(parameters);
        EnsureNoCertificateHeaders(parameters);
        EnsureNoPartialIv(parameters);

        var binding = GetMacBinding(recipients.ContentAlgorithm, nameof(recipients));
        var macAlgorithm = (SignatureAlgorithm)binding.JoseAlgorithm;
        var algorithms = GetRecipientAlgorithms(recipients);

        var callerHeaders = new CoseHeaderArgument(
            parameters.ProtectedHeaders,
            parameters.UnprotectedHeaders,
            nameof(parameters)
        );
        var (protectedHeaders, unprotectedHeaders) = BuildHeaders(
            callerHeaders,
            null,
            recipients.ContentAlgorithm.Identifier
        );
        var protectedBytes = CborMapWriter.EncodeProtected(protectedHeaders);

        SecretKey macKey;
        List<CoseLayerEntry> entries;
        // See ADR-1742.
        if (algorithms[0] is CoseEcdhAlgorithm { SupportsKeyWrapping: false } ecdh)
        {
            var macKeySize = macAlgorithm.HashAlgorithmName.GetHashSizeBits() / BitsPerByte;
            using var lease = BufferFactory.Rent(
                macKeySize,
                isSensitive: true,
                out Span<byte> derivedKey
            );
            var entry = NewEcdhRecipientEntry(
                recipients.Recipients[0],
                ecdh,
                recipients.ContentAlgorithm.Identifier,
                derivedKey,
                nameof(recipients)
            );
            macKey = CreateMacKey(macAlgorithm, derivedKey)
                ?? throw new ArgumentException(
                    "The message authentication code algorithm does not accept a key of the size its hash needs.",
                    nameof(recipients)
                );
            entries = [entry];
        }
        else if (!algorithms[0].SupportsKeyWrapping)
        {
            macKey = recipients.Recipients[0].Credentials.SecretKey;
            if (macKey is not SymmetricSecretKey || !macAlgorithm.IsKeyCompatible(macKey))
                throw new ArgumentException(
                    "The direct recipient key does not suit the message authentication code algorithm.",
                    nameof(recipients)
                );

            entries = [NewRecipientEntry(recipients.Recipients[0], [], nameof(recipients))];
        }
        else
        {
            var contentKeySize = macAlgorithm.HashAlgorithmName.GetHashSizeBits() / BitsPerByte;
            using var lease = BufferFactory.Rent(
                contentKeySize,
                isSensitive: true,
                out Span<byte> contentKey
            );
            RandomSource.Fill(contentKey);

            var keyMetadata = new KeyMetadata();
            macKey = SecretKeyFactory.CreateSymmetric(keyMetadata, contentKey);
            if (!macAlgorithm.IsKeyCompatible(macKey))
                throw new ArgumentException(
                    "The message authentication code algorithm does not accept a key of the size its hash needs.",
                    nameof(recipients)
                );

            entries = WrapForRecipients(recipients, algorithms, contentKey);
        }

        var structure = CoseStructures.Mac(
            "MAC",
            protectedBytes,
            parameters.ExternalAad.Span,
            content
        );
        var carriedContent = CarriedContent(content, parameters);
        var tag = ComputeTag(binding, macKey, structure);
        return CoseMessageWriter.Mac(
            parameters.OmitTag ? null : CoseTags.Mac,
            protectedBytes,
            unprotectedHeaders,
            carriedContent,
            tag,
            entries
        );
    }

    private CoseVerifiedMessage VerifyMac0(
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
            CoseAlgorithmKind.Mac,
            AlgorithmCatalog
        );
        var structure = CoseStructures.Mac(
            "MAC0",
            parsed.Body.EffectiveProtected.Span,
            parameters.ExternalAad.Span,
            payload.Span
        );

        var candidates = SelectKeys(parsed.Body, binding, parameters, SecretKeyUses.Signature);
        if (candidates.Count == 0)
            throw new CoseException(CoseFailureCodes.KeyNotFound, "No key can verify the message.");

        foreach (var key in candidates)
        {
            if (TagMatches(binding, key, structure, parsed.Authenticator.Span))
                return new CoseVerifiedMessage
                {
                    MessageType = CoseMessageType.Mac0,
                    Content = payload,
                    ProtectedHeaders = parsed.Body.Protected,
                    UnprotectedHeaders = parsed.Body.Unprotected,
                    Algorithm = binding.Algorithm,
                    Key = key,
                };
        }

        throw new CoseException(
            CoseFailureCodes.InvalidSignature,
            "The message authentication code does not verify."
        );
    }

    private CoseVerifiedMessage VerifyMac(
        ParsedCoseMessage parsed,
        CoseVerificationParameters parameters
    )
    {
        var mac = ReadMacMessage(parsed, parameters);
        var eligible = GetEligibleRecipients(parsed, parameters.ValidKeyDistributionAlgorithms);

        var sawCandidate = false;
        foreach (var (recipient, recipientBinding) in eligible)
        {
            var keyDistribution = (KeyManagementAlgorithm)recipientBinding.JoseAlgorithm;
            var candidates = SelectMacRecipientKeys(
                recipient,
                keyDistribution,
                mac.Algorithm,
                parameters
            );
            sawCandidate |= candidates.Count > 0;

            foreach (var candidate in candidates)
            {
                if (
                    TryGetMacKey(
                        mac,
                        keyDistribution,
                        candidate,
                        recipient,
                        parameters.SenderKeys,
                        out var macKey
                    ) && TagMatches(mac.Binding, macKey, mac.Structure, parsed.Authenticator.Span)
                )
                    return CreateMacVerifiedMessage(mac, recipient, candidate);
            }
        }

        throw CreateMacRecipientFailure(sawCandidate);
    }

    /// <summary>
    /// Resolves what each way of verifying a <c>COSE_Mac</c> message shares: its content, its message authentication
    /// code algorithm and its <c>MAC_structure</c>.
    /// </summary>
    /// <param name="parsed">The parsed message.</param>
    /// <param name="parameters">What the verifier accepts.</param>
    /// <returns>The message, resolved.</returns>
    // See ADR-1739.
    private MacMessage ReadMacMessage(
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
            CoseAlgorithmKind.Mac,
            AlgorithmCatalog
        );
        var macAlgorithm = (SignatureAlgorithm)binding.JoseAlgorithm;
        var structure = CoseStructures.Mac(
            "MAC",
            parsed.Body.EffectiveProtected.Span,
            parameters.ExternalAad.Span,
            payload.Span
        );
        return new MacMessage(parsed, binding, macAlgorithm, payload, structure);
    }

    /// <summary>
    /// Selects the caller's keys that may yield the MAC key of a <c>COSE_Mac</c> recipient: a symmetric key the
    /// message authentication code algorithm accepts for a direct recipient, and a key its key distribution algorithm
    /// accepts otherwise.
    /// </summary>
    /// <param name="recipient">The recipient.</param>
    /// <param name="keyDistribution">The recipient's key distribution algorithm.</param>
    /// <param name="macAlgorithm">The message authentication code algorithm.</param>
    /// <param name="parameters">What the verifier accepts.</param>
    /// <returns>The candidate keys.</returns>
    /// <exception cref="CoseException">A direct recipient carries ciphertext.</exception>
    // See ADR-1739.
    private List<SecretKey> SelectMacRecipientKeys(
        ParsedCoseLayer recipient,
        KeyManagementAlgorithm keyDistribution,
        SignatureAlgorithm macAlgorithm,
        CoseVerificationParameters parameters
    )
    {
        // See ADR-1742.
        if (keyDistribution is CoseEcdhAlgorithm { SupportsKeyWrapping: false } ecdh)
            return SelectEcdhKeys(recipient, ecdh, parameters.Keys, parameters.ClockSkew);

        if (keyDistribution.SupportsKeyWrapping)
            return SelectKeys(
                recipient,
                keyDistribution.Name,
                keyDistribution.IsKeyCompatible,
                parameters.Keys,
                SecretKeyUses.Encryption,
                parameters.ClockSkew
            );

        if (recipient.Third.Length != 0)
            throw CborGuard.Invalid("A direct recipient carries ciphertext.");

        return SelectKeys(
            recipient,
            macAlgorithm.Name,
            key => key is SymmetricSecretKey && macAlgorithm.IsKeyCompatible(key),
            parameters.Keys,
            SecretKeyUses.Signature,
            parameters.ClockSkew
        );
    }

    /// <summary>
    /// Describes a <c>COSE_Mac</c> message that a recipient's key verified.
    /// </summary>
    /// <param name="mac">The message.</param>
    /// <param name="recipient">The recipient whose key verified it.</param>
    /// <param name="key">The key that verified it.</param>
    /// <returns>The verified message, the recipient included.</returns>
    // See ADR-1739.
    private static CoseVerifiedMessage CreateMacVerifiedMessage(
        MacMessage mac,
        ParsedCoseLayer recipient,
        SecretKey key
    ) =>
        new()
        {
            MessageType = CoseMessageType.Mac,
            Content = mac.Content,
            ProtectedHeaders = mac.Parsed.Body.Protected,
            UnprotectedHeaders = mac.Parsed.Body.Unprotected,
            Algorithm = mac.Binding.Algorithm,
            Key = key,
            Recipient = new CoseLayerHeaders
            {
                ProtectedHeaders = recipient.Protected,
                UnprotectedHeaders = recipient.Unprotected,
            },
        };

    /// <summary>
    /// Creates the failure of a <c>COSE_Mac</c> message that no recipient's key verified.
    /// </summary>
    /// <param name="sawCandidate">Whether any recipient had a candidate key.</param>
    /// <returns>The exception to throw.</returns>
    // See ADR-1739.
    private static CoseException CreateMacRecipientFailure(bool sawCandidate) =>
        new(
            sawCandidate ? CoseFailureCodes.InvalidSignature : CoseFailureCodes.KeyNotFound,
            sawCandidate
                ? "The message authentication code does not verify."
                : "No key can verify the message."
        );

    /// <summary>
    /// Gets the MAC key a candidate key yields for a <c>COSE_Mac</c> recipient: the candidate itself for a direct
    /// recipient, the key an ECDH recipient derives with it, or the content key it unwraps.
    /// </summary>
    /// <param name="mac">The message.</param>
    /// <param name="keyDistribution">The recipient's key distribution algorithm.</param>
    /// <param name="candidate">The candidate key.</param>
    /// <param name="recipient">The recipient.</param>
    /// <param name="senderKeys">The sender keys the verifier accepts for an ECDH-SS recipient.</param>
    /// <param name="macKey">The MAC key the candidate yields.</param>
    /// <returns><see langword="true"/> when the candidate yields a MAC key; otherwise, <see langword="false"/>.</returns>
    // See ADR-1739 and ADR-1742.
    private bool TryGetMacKey(
        MacMessage mac,
        KeyManagementAlgorithm keyDistribution,
        SecretKey candidate,
        ParsedCoseLayer recipient,
        IReadOnlyCollection<SecretKey> senderKeys,
        out SecretKey macKey
    )
    {
        macKey = candidate;
        if (keyDistribution is CoseEcdhAlgorithm { SupportsKeyWrapping: false } ecdh)
        {
            var derived = DeriveEcdhMacKey(mac, ecdh, candidate, recipient, senderKeys);
            if (derived is null)
                return false;

            macKey = derived;
            return true;
        }

        if (!keyDistribution.SupportsKeyWrapping)
            return true;

        var contentKeySize = Math.Max(recipient.Third.Length, 1);
        using var lease = BufferFactory.Rent(
            contentKeySize,
            isSensitive: true,
            out Span<byte> contentKey
        );
        int written;
        // See ADR-1743.
        if (keyDistribution is CoseEcdhAlgorithm ecdhWrap)
            written = UnwrapEcdhKey(ecdhWrap, recipient, candidate, senderKeys, contentKey);
        else if (
            !CoseContentKeys.TryUnwrap(
                keyDistribution,
                candidate,
                recipient.Third.Span,
                contentKey,
                out written
            )
        )
            written = 0;

        if (written == 0)
            return false;

        var created = CreateMacKey(mac.Algorithm, contentKey[..written]);
        if (created is null)
            return false;

        macKey = created;
        return true;
    }

    /// <summary>
    /// Derives the MAC key of a direct ECDH recipient of a <c>COSE_Mac</c> with a candidate key: a key of the size of
    /// the hash of the message authentication code algorithm, which the <c>COSE_KDF_Context</c> binds to that
    /// algorithm (RFC 9053 §6.3.1).
    /// </summary>
    /// <param name="mac">The message.</param>
    /// <param name="ecdh">The recipient's ECDH algorithm.</param>
    /// <param name="candidate">The candidate key.</param>
    /// <param name="recipient">The recipient.</param>
    /// <param name="senderKeys">The sender keys the verifier accepts for an ECDH-SS recipient.</param>
    /// <returns>The MAC key, or <see langword="null"/> when the candidate yields none.</returns>
    // See ADR-1742.
    private SymmetricSecretKey? DeriveEcdhMacKey(
        MacMessage mac,
        CoseEcdhAlgorithm ecdh,
        SecretKey candidate,
        ParsedCoseLayer recipient,
        IReadOnlyCollection<SecretKey> senderKeys
    )
    {
        var macKeySize = mac.Algorithm.HashAlgorithmName.GetHashSizeBits() / BitsPerByte;
        using var lease = BufferFactory.Rent(
            macKeySize,
            isSensitive: true,
            out Span<byte> derivedKey
        );
        var identifier = mac.Binding.Algorithm.Identifier;
        if (!TryDeriveEcdhKey(ecdh, recipient, candidate, senderKeys, identifier, derivedKey))
            return null;

        return CreateMacKey(mac.Algorithm, derivedKey);
    }

    /// <summary>
    /// Creates the MAC key from a recipient's unwrapped content key, when the message authentication code algorithm
    /// accepts it.
    /// </summary>
    /// <param name="macAlgorithm">The message authentication code algorithm.</param>
    /// <param name="contentKey">The unwrapped content key.</param>
    /// <returns>The MAC key, or <see langword="null"/> when the algorithm doesn't accept it.</returns>
    // See ADR-1739.
    private SymmetricSecretKey? CreateMacKey(
        SignatureAlgorithm macAlgorithm,
        ReadOnlySpan<byte> contentKey
    )
    {
        var keyMetadata = new KeyMetadata();
        var macKey = SecretKeyFactory.CreateSymmetric(keyMetadata, contentKey);
        return macAlgorithm.IsKeyCompatible(macKey) ? macKey : null;
    }

    private List<(
        ParsedCoseLayer Recipient,
        CoseAlgorithmBinding Binding
    )> ResolveEligibleRecipients(
        IReadOnlyList<ParsedCoseLayer> recipients,
        IReadOnlyCollection<int> permitted,
        out CoseRecipientSkip skipped
    )
    {
        skipped = CoseRecipientSkip.Unsupported;
        var eligible = new List<(ParsedCoseLayer, CoseAlgorithmBinding)>(recipients.Count);
        foreach (var recipient in recipients)
        {
            var binding = CoseContentKeys.ResolveRecipient(
                recipient,
                permitted,
                AlgorithmCatalog,
                out var skip
            );
            if (binding is null)
            {
                if (skip == CoseRecipientSkip.NotPermitted)
                    skipped = skip;

                continue;
            }

            if (
                recipients.Count > 1
                && binding.JoseAlgorithm is KeyManagementAlgorithm { SupportsKeyWrapping: false }
            )
                throw new CoseException(
                    CoseFailureCodes.InvalidHeader,
                    "A direct recipient is not the only recipient of the message."
                );

            eligible.Add((recipient, binding));
        }

        return eligible;
    }

    /// <summary>
    /// Finds the registered COSE message authentication code algorithm.
    /// </summary>
    /// <param name="algorithm">The algorithm.</param>
    /// <param name="parameterName">The name of the caller's argument that carries <paramref name="algorithm"/>.</param>
    /// <returns>The algorithm's binding.</returns>
    /// <exception cref="ArgumentException">The algorithm is not a registered COSE message authentication code
    /// algorithm.</exception>
    private CoseAlgorithmBinding GetMacBinding(CoseAlgorithm algorithm, string parameterName)
    {
        if (
            !AlgorithmCatalog.TryGet(algorithm.Identifier, out var binding)
            || binding.Algorithm.Kind != CoseAlgorithmKind.Mac
            || binding.JoseAlgorithm is not SignatureAlgorithm
        )
            throw new ArgumentException(
                "The algorithm is not a registered COSE message authentication code algorithm.",
                parameterName
            );

        return binding;
    }

    /// <summary>
    /// Resolves the key distribution algorithm of each recipient of a message that is written, and checks that a direct
    /// recipient is the only one and that only an ECDH-SS recipient has a sender key.
    /// </summary>
    /// <param name="recipients">The recipients of the message.</param>
    /// <returns>The key distribution algorithm of each recipient, in order.</returns>
    /// <exception cref="ArgumentException">A recipient or the set of recipients is not valid for the message.</exception>
    private List<KeyManagementAlgorithm> GetRecipientAlgorithms(CoseRecipients recipients)
    {
        if (recipients.Recipients.Length > Options.MaxRecipients)
            throw new ArgumentException(
                "A message may carry no more recipients than the configured maximum.",
                nameof(recipients)
            );

        var algorithms = new List<KeyManagementAlgorithm>(recipients.Recipients.Length);
        foreach (var recipient in recipients.Recipients)
        {
            if (
                !CoseContentKeys.TryGetKeyDistribution(
                    recipient.Credentials,
                    AlgorithmCatalog,
                    out var algorithm
                )
            )
                throw new ArgumentException(
                    "A recipient algorithm is not a registered key distribution algorithm that suits its key.",
                    nameof(recipients)
                );

            // See ADR-1742 and ADR-1743.
            if (
                recipient.SenderKey is not null
                && algorithm is not CoseEcdhAlgorithm { IsStatic: true }
            )
                throw new ArgumentException(
                    "Only an ECDH-SS recipient takes a sender key.",
                    nameof(recipients)
                );

            algorithms.Add(algorithm);
        }

        if (algorithms.Count > 1)
        {
            foreach (var algorithm in algorithms)
            {
                if (!algorithm.SupportsKeyWrapping)
                    throw new ArgumentException(
                        "A direct recipient must be the only recipient of a message.",
                        nameof(recipients)
                    );
            }
        }

        return algorithms;
    }

    private List<CoseLayerEntry> WrapForRecipients(
        CoseRecipients recipients,
        List<KeyManagementAlgorithm> algorithms,
        ReadOnlySpan<byte> contentKey
    )
    {
        var entries = new List<CoseLayerEntry>(algorithms.Count);
        for (var index = 0; index < algorithms.Count; index++)
        {
            var recipient = recipients.Recipients[index];
            // See ADR-1743.
            if (algorithms[index] is CoseEcdhAlgorithm { SupportsKeyWrapping: true } ecdhWrap)
            {
                var ecdhEntry = NewEcdhKeyWrapRecipientEntry(
                    recipient,
                    ecdhWrap,
                    contentKey,
                    nameof(recipients)
                );
                entries.Add(ecdhEntry);
                continue;
            }

            using var writer = BufferFactory.CreateContiguousBufferWriter(isSensitive: false);
            var wrapHeaders = new Dictionary<string, object>();
            algorithms[index]
                .WrapKey(recipient.Credentials.SecretKey, wrapHeaders, contentKey, writer);
            var wrapped = writer.WrittenSpan.ToArray();
            var entry = NewRecipientEntry(recipient, wrapped, nameof(recipients));
            entries.Add(entry);
        }

        return entries;
    }

    /// <summary>
    /// Builds the layer of a recipient: its header parameters, with its algorithm and its key's identifier, and its
    /// wrapped content key.
    /// </summary>
    /// <param name="recipient">The recipient.</param>
    /// <param name="ciphertext">The wrapped content key, or no bytes for a direct recipient.</param>
    /// <param name="parameterName">The name of the caller's argument that carries <paramref name="recipient"/>.</param>
    /// <returns>The recipient's layer.</returns>
    /// <exception cref="ArgumentException">A header parameter is owned by the library or invalid.</exception>
    private CoseLayerEntry NewRecipientEntry(
        CoseRecipient recipient,
        byte[] ciphertext,
        string parameterName
    )
    {
        var recipientHeaders = new CoseHeaderArgument(
            FrozenDictionary<CoseLabel, CoseValue>.Empty,
            recipient.UnprotectedHeaders,
            parameterName
        );
        CoseHeaderPolicy.ValidateWrite(recipientHeaders, Options.MaxNestingDepth);

        var unprotectedHeaders = new Dictionary<CoseLabel, CoseValue>(recipient.UnprotectedHeaders)
        {
            [CoseHeaderLabels.Algorithm] = CoseValue.FromInt64(
                recipient.Credentials.Algorithm.Identifier
            ),
        };
        if (
            recipient.Credentials.SecretKey.KeyId is { Length: > 0 } keyId
            && !unprotectedHeaders.ContainsKey(CoseHeaderLabels.KeyId)
        )
        {
            var keyIdBytes = CoseKeyIdentifiers.GetBytes(keyId);
            unprotectedHeaders[CoseHeaderLabels.KeyId] = CoseValue.FromByteString(keyIdBytes);
        }

        return new CoseLayerEntry([], unprotectedHeaders, ciphertext);
    }

    private static byte[] ComputeTag(CoseAlgorithmBinding binding, SecretKey key, byte[] structure)
    {
        var algorithm = (SignatureAlgorithm)binding.JoseAlgorithm;
        var full = new byte[algorithm.GetSignatureSizeBytes(key.KeySizeBits)];
        if (!algorithm.TrySign(key, structure, full, out var written))
            throw new InvalidOperationException("The authentication code does not fit its buffer.");

        return full.AsSpan(0, binding.Algorithm.TagSizeBytes ?? written).ToArray();
    }

    private static bool TagMatches(
        CoseAlgorithmBinding binding,
        SecretKey key,
        byte[] structure,
        ReadOnlySpan<byte> received
    )
    {
        try
        {
            var tag = ComputeTag(binding, key, structure);
            return CryptographicOperations.FixedTimeEquals(tag, received);
        }
        catch (Exception exception) when (exception is ArgumentException or CryptographicException)
        {
            return false;
        }
    }
}
