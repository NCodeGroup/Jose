// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Cose.Algorithms;
using NCode.Cose.Cbor;
using NCode.Cose.Messages;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Secrets;
using NCode.Secrets.Keys;

namespace NCode.Cose;

internal partial class DefaultCoseSerializer
{
    /// <summary>
    /// Encrypts content as a <c>COSE_Encrypt0</c> message with a key the recipient already knows.
    /// </summary>
    /// <param name="content">The plaintext.</param>
    /// <param name="credentials">The symmetric key and its content encryption algorithm.</param>
    /// <param name="parameters">The header parameters and the encoding choices.</param>
    /// <returns>The encoded message.</returns>
    private byte[] EncodeEncrypt0Message(
        ReadOnlySpan<byte> content,
        CoseCredentials credentials,
        CoseEncodingParameters parameters
    )
    {
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(parameters);
        EnsureNoCertificateHeaders(parameters);

        var (_, algorithm) = GetEncryptionBinding(credentials.Algorithm, nameof(credentials));
        if (
            credentials.SecretKey is not SymmetricSecretKey key
            || key.KeySizeBytes != algorithm.ContentKeySizeBytes
        )
            throw new ArgumentException(
                "The key is not exactly the size the content encryption algorithm needs.",
                nameof(credentials)
            );

        var callerHeaders = new CoseHeaderArgument(
            parameters.ProtectedHeaders,
            parameters.UnprotectedHeaders,
            nameof(parameters)
        );
        var (protectedHeaders, unprotectedHeaders) = BuildHeaders(
            callerHeaders,
            key,
            credentials.Algorithm.Identifier
        );
        var protectedBytes = CborMapWriter.EncodeProtected(protectedHeaders);

        var nonce = CreateNonce(algorithm, parameters, unprotectedHeaders);

        using var keyLease = key.RentPrivateKey(out var keyBytes);

        var structure = CoseStructures.Encrypt(
            "Encrypt0",
            protectedBytes,
            parameters.ExternalAad.Span
        );
        var ciphertext = Encrypt(algorithm, keyBytes, nonce, content, structure);

        var carriedContent = CarriedContent(ciphertext, parameters);
        return CoseMessageWriter.Encrypt0(
            parameters.OmitTag ? null : CoseTags.Encrypt0,
            protectedBytes,
            unprotectedHeaders,
            carriedContent
        );
    }

    /// <summary>
    /// Encrypts content as a <c>COSE_Encrypt</c> message whose content key reaches the recipients directly or wrapped.
    /// </summary>
    /// <param name="content">The plaintext.</param>
    /// <param name="recipients">The content encryption algorithm and the recipients.</param>
    /// <param name="parameters">The header parameters and the encoding choices.</param>
    /// <returns>The encoded message.</returns>
    private byte[] EncodeEncryptMessage(
        ReadOnlySpan<byte> content,
        CoseRecipients recipients,
        CoseEncodingParameters parameters
    )
    {
        ArgumentNullException.ThrowIfNull(recipients);
        ArgumentNullException.ThrowIfNull(parameters);
        EnsureNoCertificateHeaders(parameters);

        var (_, algorithm) = GetEncryptionBinding(recipients.ContentAlgorithm, nameof(recipients));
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

        using var lease = BufferFactory.Rent(
            algorithm.ContentKeySizeBytes,
            isSensitive: true,
            out Span<byte> contentKey
        );
        List<CoseLayerEntry> entries;
        if (algorithms[0] is CoseEcdhAlgorithm { SupportsKeyWrapping: false } ecdh)
        {
            var entry = NewEcdhRecipientEntry(
                recipients.Recipients[0],
                ecdh,
                recipients.ContentAlgorithm.Identifier,
                contentKey,
                nameof(recipients)
            );
            entries = [entry];
        }
        else if (!algorithms[0].SupportsKeyWrapping)
        {
            var recipient = recipients.Recipients[0];
            if (
                recipient.Credentials.SecretKey is not SymmetricSecretKey direct
                || direct.KeySizeBytes != algorithm.ContentKeySizeBytes
            )
                throw new ArgumentException(
                    "The direct recipient key is not exactly the size the content encryption algorithm needs.",
                    nameof(recipients)
                );

            var directHeaders = new Dictionary<string, object>();
            algorithms[0].NewKey(direct, directHeaders, contentKey);
            entries = [NewRecipientEntry(recipient, [], nameof(recipients))];
        }
        else
        {
            RandomSource.Fill(contentKey);
            entries = WrapForRecipients(recipients, algorithms, contentKey);
        }

        var nonce = CreateNonce(algorithm, parameters, unprotectedHeaders);

        var structure = CoseStructures.Encrypt(
            "Encrypt",
            protectedBytes,
            parameters.ExternalAad.Span
        );
        var ciphertext = Encrypt(algorithm, contentKey, nonce, content, structure);

        var carriedContent = CarriedContent(ciphertext, parameters);
        return CoseMessageWriter.Encrypt(
            parameters.OmitTag ? null : CoseTags.Encrypt,
            protectedBytes,
            unprotectedHeaders,
            carriedContent,
            entries
        );
    }

    /// <summary>
    /// Decrypts an encrypted message and writes its plaintext to the caller's buffer. The algorithm must be one the
    /// caller permits and must be protected, and the authentication tag must verify with one of the caller's keys; the
    /// plaintext is written only when it does.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the decrypting party accepts.</param>
    /// <param name="plaintext">The writer that receives the plaintext.</param>
    /// <typeparam name="TWriter">The type of the writer.</typeparam>
    /// <returns>What decrypted the message.</returns>
    private CoseDecryptedMessage DecryptMessage<TWriter>(
        ReadOnlyMemory<byte> message,
        CoseDecryptionParameters parameters,
        ref TWriter plaintext
    )
        where TWriter : IBufferWriter<byte>, allows ref struct
    {
        ArgumentNullException.ThrowIfNull(parameters);
        // ThrowIfNull takes an object, which a ref struct can't be converted to.
        if (plaintext is null)
            throw new ArgumentNullException(nameof(plaintext));

        var encrypted = ReadEncryptedMessage(message, parameters);
        if (encrypted.Parsed.MessageType == CoseMessageType.Encrypt0)
            return DecryptEncrypt0(encrypted, parameters, ref plaintext);

        return DecryptEncrypt(
            encrypted.Parsed,
            parameters,
            encrypted.Binding,
            encrypted.Algorithm,
            encrypted.Nonce,
            encrypted.Ciphertext,
            encrypted.Structure,
            ref plaintext
        );
    }

    /// <summary>
    /// Reads an encrypted message and resolves what each way of decrypting it shares: its content encryption algorithm,
    /// its initialization vector, its ciphertext and its <c>Enc_structure</c>.
    /// </summary>
    /// <param name="message">The encoded message.</param>
    /// <param name="parameters">What the decrypting party accepts.</param>
    /// <returns>The message, read and resolved.</returns>
    // See ADR-1733.
    private EncryptedMessage ReadEncryptedMessage(
        ReadOnlyMemory<byte> message,
        CoseDecryptionParameters parameters
    )
    {
        if (parameters.ValidAlgorithms.Count == 0)
            throw new ArgumentException(
                "At least one valid algorithm must be named.",
                nameof(parameters)
            );

        if (parameters.ClockSkew < TimeSpan.Zero)
            throw new ArgumentException("The clock skew must not be negative.", nameof(parameters));

        var parsed = CoseMessageReader.Read(message, parameters.UntaggedMessageType, Options);
        if (parsed.MessageType is not (CoseMessageType.Encrypt0 or CoseMessageType.Encrypt))
            throw new CoseException(
                CoseFailureCodes.UnsupportedMessageType,
                "The message is not a type that can be decrypted."
            );

        var ciphertext = ResolveContent(parsed, parameters.DetachedContent);
        CoseHeaderPolicy.EnsureCriticalUnderstood(
            parsed.Body.Protected,
            parameters.UnderstoodCriticalHeaders
        );
        var binding = CoseHeaderPolicy.ResolveLayerAlgorithm(
            parsed.Body,
            parameters.ValidAlgorithms,
            CoseAlgorithmKind.ContentEncryption,
            AlgorithmCatalog
        );
        var algorithm = (AuthenticatedEncryptionAlgorithm)binding.JoseAlgorithm;

        var nonce = ReadNonce(parsed.Body, algorithm, parameters.BaseIv);
        if (ciphertext.Length < algorithm.AuthenticationTagSizeBytes)
            throw new CoseException(
                CoseFailureCodes.DecryptionFailed,
                "The ciphertext is shorter than its authentication tag."
            );

        var isEncrypt0 = parsed.MessageType == CoseMessageType.Encrypt0;
        var structure = CoseStructures.Encrypt(
            isEncrypt0 ? "Encrypt0" : "Encrypt",
            parsed.Body.EffectiveProtected.Span,
            parameters.ExternalAad.Span
        );
        return new EncryptedMessage(parsed, binding, algorithm, nonce, ciphertext, structure);
    }

    /// <summary>
    /// Decrypts a <c>COSE_Encrypt0</c> message with the first of the caller's keys that decrypts it, and writes the
    /// plaintext to the caller's buffer.
    /// </summary>
    /// <param name="parsed">The parsed message.</param>
    /// <param name="parameters">What the decrypting party accepts.</param>
    /// <param name="binding">The content encryption algorithm of the message.</param>
    /// <param name="algorithm">The implementation of the content encryption algorithm.</param>
    /// <param name="nonce">The initialization vector.</param>
    /// <param name="ciphertext">The ciphertext, followed by its authentication tag.</param>
    /// <param name="structure">The encoded <c>Enc_structure</c>, the additional authenticated data.</param>
    /// <param name="plaintext">The writer that receives the plaintext.</param>
    /// <typeparam name="TWriter">The type of the writer.</typeparam>
    /// <returns>What decrypted the message.</returns>
    /// <exception cref="CoseException">No key fits the message, or no key decrypts it.</exception>
    private CoseDecryptedMessage DecryptEncrypt0<TWriter>(
        ParsedCoseMessage parsed,
        CoseDecryptionParameters parameters,
        CoseAlgorithmBinding binding,
        AuthenticatedEncryptionAlgorithm algorithm,
        ReadOnlyMemory<byte> nonce,
        ReadOnlyMemory<byte> ciphertext,
        byte[] structure,
        ref TWriter plaintext
    )
        where TWriter : IBufferWriter<byte>, allows ref struct
    {
        var candidates = SelectKeys(
            parsed.Body,
            algorithm.Name,
            key => key is SymmetricSecretKey && key.KeySizeBytes == algorithm.ContentKeySizeBytes,
            parameters.Keys,
            SecretKeyUses.Encryption,
            parameters.ClockSkew
        );
        if (candidates.Count == 0)
            throw new CoseException(
                CoseFailureCodes.KeyNotFound,
                "No key can decrypt the message."
            );

        foreach (var candidate in candidates)
        {
            using var keyLease = ((SymmetricSecretKey)candidate).RentPrivateKey(out var keyBytes);

            if (
                TryDecrypt(
                    algorithm,
                    keyBytes,
                    nonce.Span,
                    ciphertext.Span,
                    structure,
                    ref plaintext
                )
            )
                return new CoseDecryptedMessage
                {
                    MessageType = CoseMessageType.Encrypt0,
                    ProtectedHeaders = parsed.Body.Protected,
                    UnprotectedHeaders = parsed.Body.Unprotected,
                    Algorithm = binding.Algorithm,
                    Key = candidate,
                };
        }

        throw new CoseException(CoseFailureCodes.DecryptionFailed, "The message does not decrypt.");
    }

    /// <summary>
    /// Decrypts a <c>COSE_Encrypt</c> message with the content key of the first recipient that one of the caller's
    /// keys unwraps, and writes the plaintext to the caller's buffer.
    /// </summary>
    /// <param name="parsed">The parsed message.</param>
    /// <param name="parameters">What the decrypting party accepts.</param>
    /// <param name="binding">The content encryption algorithm of the message.</param>
    /// <param name="algorithm">The implementation of the content encryption algorithm.</param>
    /// <param name="nonce">The initialization vector.</param>
    /// <param name="ciphertext">The ciphertext, followed by its authentication tag.</param>
    /// <param name="structure">The encoded <c>Enc_structure</c>, the additional authenticated data.</param>
    /// <param name="plaintext">The writer that receives the plaintext.</param>
    /// <typeparam name="TWriter">The type of the writer.</typeparam>
    /// <returns>What decrypted the message, the recipient included.</returns>
    /// <exception cref="CoseException">No recipient uses a permitted algorithm, no key fits a recipient, or no key
    /// decrypts the message.</exception>
    private CoseDecryptedMessage DecryptEncrypt<TWriter>(
        ParsedCoseMessage parsed,
        CoseDecryptionParameters parameters,
        CoseAlgorithmBinding binding,
        AuthenticatedEncryptionAlgorithm algorithm,
        ReadOnlyMemory<byte> nonce,
        ReadOnlyMemory<byte> ciphertext,
        byte[] structure,
        ref TWriter plaintext
    )
        where TWriter : IBufferWriter<byte>, allows ref struct
    {
        var eligible = GetEligibleRecipients(parsed, parameters.ValidKeyDistributionAlgorithms);

        var sawCandidate = false;
        foreach (var (recipient, recipientBinding) in eligible)
        {
            var keyDistribution = (KeyManagementAlgorithm)recipientBinding.JoseAlgorithm;
            var candidates = SelectRecipientKeys(recipient, keyDistribution, algorithm, parameters);
            sawCandidate |= candidates.Count > 0;

            foreach (var candidate in candidates)
            {
                var contentKeySize = Math.Max(
                    recipient.Third.Length,
                    algorithm.ContentKeySizeBytes
                );
                using var lease = BufferFactory.Rent(
                    contentKeySize,
                    isSensitive: true,
                    out Span<byte> contentKey
                );
                int written;
                if (keyDistribution is CoseEcdhAlgorithm { SupportsKeyWrapping: false } ecdh)
                {
                    written = algorithm.ContentKeySizeBytes;
                    if (
                        !TryDeriveEcdhKey(
                            ecdh,
                            recipient,
                            candidate,
                            parameters.SenderKeys,
                            binding.Algorithm.Identifier,
                            contentKey[..written]
                        )
                    )
                        continue;
                }
                else if (keyDistribution is CoseEcdhAlgorithm ecdhWrap)
                {
                    // See ADR-1743.
                    written = UnwrapEcdhKey(
                        ecdhWrap,
                        recipient,
                        candidate,
                        parameters.SenderKeys,
                        contentKey
                    );
                    if (written != algorithm.ContentKeySizeBytes)
                        continue;
                }
                else if (
                    !CoseContentKeys.TryUnwrap(
                        keyDistribution,
                        candidate,
                        recipient.Third.Span,
                        contentKey,
                        out written
                    )
                    || written != algorithm.ContentKeySizeBytes
                )
                    continue;

                if (
                    TryDecrypt(
                        algorithm,
                        contentKey[..written],
                        nonce.Span,
                        ciphertext.Span,
                        structure,
                        ref plaintext
                    )
                )
                    return CreateDecryptedMessage(parsed, binding, recipient, candidate);
            }
        }

        throw CreateRecipientFailure(sawCandidate);
    }

    /// <summary>
    /// Decrypts a <c>COSE_Encrypt0</c> message, which has no recipient to unwrap, so both ways of decrypting run the
    /// same code.
    /// </summary>
    /// <param name="encrypted">The message, read and resolved.</param>
    /// <param name="parameters">What the decrypting party accepts.</param>
    /// <param name="plaintext">The writer that receives the plaintext.</param>
    /// <typeparam name="TWriter">The type of the writer.</typeparam>
    /// <returns>What decrypted the message.</returns>
    // See ADR-1733.
    private CoseDecryptedMessage DecryptEncrypt0<TWriter>(
        EncryptedMessage encrypted,
        CoseDecryptionParameters parameters,
        ref TWriter plaintext
    )
        where TWriter : IBufferWriter<byte>, allows ref struct =>
        DecryptEncrypt0(
            encrypted.Parsed,
            parameters,
            encrypted.Binding,
            encrypted.Algorithm,
            encrypted.Nonce,
            encrypted.Ciphertext,
            encrypted.Structure,
            ref plaintext
        );

    /// <summary>
    /// Finds the recipients of a <c>COSE_Encrypt</c> or <c>COSE_Mac</c> message that use a permitted key distribution
    /// algorithm.
    /// </summary>
    /// <param name="parsed">The parsed message.</param>
    /// <param name="permitted">The key distribution algorithms the caller permits.</param>
    /// <returns>The eligible recipients, each with its key distribution algorithm.</returns>
    /// <exception cref="CoseException">No recipient uses a permitted algorithm.</exception>
    // See ADR-1733 and ADR-1739.
    private List<(ParsedCoseLayer Recipient, CoseAlgorithmBinding Binding)> GetEligibleRecipients(
        ParsedCoseMessage parsed,
        IReadOnlyCollection<int> permitted
    )
    {
        var eligible = ResolveEligibleRecipients(parsed.Recipients, permitted, out var skipped);
        if (eligible.Count == 0)
            throw new CoseException(
                skipped == CoseRecipientSkip.NotPermitted
                    ? CoseFailureCodes.AlgorithmNotPermitted
                    : CoseFailureCodes.UnsupportedAlgorithm,
                "No recipient of the message uses a permitted algorithm."
            );

        return eligible;
    }

    /// <summary>
    /// Describes a <c>COSE_Encrypt</c> message that a recipient's key decrypted.
    /// </summary>
    /// <param name="parsed">The parsed message.</param>
    /// <param name="binding">The content encryption algorithm of the message.</param>
    /// <param name="recipient">The recipient whose content key decrypted the message.</param>
    /// <param name="key">The caller's key that unwrapped the content key.</param>
    /// <returns>What decrypted the message, the recipient included.</returns>
    // See ADR-1733.
    private static CoseDecryptedMessage CreateDecryptedMessage(
        ParsedCoseMessage parsed,
        CoseAlgorithmBinding binding,
        ParsedCoseLayer recipient,
        SecretKey key
    ) =>
        new()
        {
            MessageType = CoseMessageType.Encrypt,
            ProtectedHeaders = parsed.Body.Protected,
            UnprotectedHeaders = parsed.Body.Unprotected,
            Algorithm = binding.Algorithm,
            Key = key,
            Recipient = new CoseLayerHeaders
            {
                ProtectedHeaders = recipient.Protected,
                UnprotectedHeaders = recipient.Unprotected,
            },
        };

    /// <summary>
    /// Creates the failure of a <c>COSE_Encrypt</c> message that no recipient's key decrypted.
    /// </summary>
    /// <param name="sawCandidate">Whether any of the caller's keys fit a recipient.</param>
    /// <returns>The exception to throw.</returns>
    // See ADR-1733.
    private static CoseException CreateRecipientFailure(bool sawCandidate) =>
        new(
            sawCandidate ? CoseFailureCodes.DecryptionFailed : CoseFailureCodes.KeyNotFound,
            sawCandidate ? "The message does not decrypt." : "No key can decrypt the message."
        );

    /// <summary>
    /// Selects the caller's keys that may yield the content key of a <c>COSE_Encrypt</c> recipient: a symmetric key of
    /// the content key's size for a direct recipient, and a key its key distribution algorithm accepts otherwise.
    /// </summary>
    /// <param name="recipient">The recipient.</param>
    /// <param name="keyDistribution">The recipient's key distribution algorithm.</param>
    /// <param name="algorithm">The content encryption algorithm of the message.</param>
    /// <param name="parameters">What the decrypting party accepts.</param>
    /// <returns>The candidate keys.</returns>
    /// <exception cref="CoseException">A direct recipient carries ciphertext.</exception>
    // See ADR-1733.
    private List<SecretKey> SelectRecipientKeys(
        ParsedCoseLayer recipient,
        KeyManagementAlgorithm keyDistribution,
        AuthenticatedEncryptionAlgorithm algorithm,
        CoseDecryptionParameters parameters
    )
    {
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
            algorithm.Name,
            key => key is SymmetricSecretKey && key.KeySizeBytes == algorithm.ContentKeySizeBytes,
            parameters.Keys,
            SecretKeyUses.Encryption,
            parameters.ClockSkew
        );
    }

    /// <summary>
    /// Finds the registered COSE content encryption algorithm.
    /// </summary>
    /// <param name="algorithm">The algorithm.</param>
    /// <param name="parameterName">The name of the caller's argument that carries <paramref name="algorithm"/>.</param>
    /// <returns>The algorithm's binding and its authenticated encryption algorithm.</returns>
    /// <exception cref="ArgumentException">The algorithm is not a registered COSE content encryption
    /// algorithm.</exception>
    private (
        CoseAlgorithmBinding Binding,
        AuthenticatedEncryptionAlgorithm Algorithm
    ) GetEncryptionBinding(CoseAlgorithm algorithm, string parameterName)
    {
        if (
            !AlgorithmCatalog.TryGet(algorithm.Identifier, out var binding)
            || binding.Algorithm.Kind != CoseAlgorithmKind.ContentEncryption
            || binding.JoseAlgorithm is not AuthenticatedEncryptionAlgorithm aead
        )
            throw new ArgumentException(
                "The algorithm is not a registered COSE content encryption algorithm.",
                parameterName
            );

        return (binding, aead);
    }

    /// <summary>
    /// Makes the nonce of an encrypted message and writes the header parameter that carries it: a random <c>IV</c>,
    /// or, when the encoding parameters give a Partial IV, that <c>Partial IV</c> and the nonce it makes with their
    /// Base IV (RFC 9052 §3.1).
    /// </summary>
    /// <param name="algorithm">The content encryption algorithm.</param>
    /// <param name="parameters">The encoding parameters.</param>
    /// <param name="unprotectedHeaders">The unprotected bucket of the message body, which gains the parameter.</param>
    /// <returns>The nonce.</returns>
    /// <exception cref="ArgumentException">The encoding parameters give a Base IV or a Partial IV without the other,
    /// or ones that make no nonce of the size the algorithm needs.</exception>
    // See ADR-1737 decision 3.
    private byte[] CreateNonce(
        AuthenticatedEncryptionAlgorithm algorithm,
        CoseEncodingParameters parameters,
        Dictionary<CoseLabel, CoseValue> unprotectedHeaders
    )
    {
        if (parameters.BaseIv is null && parameters.PartialIv is null)
        {
            var random = new byte[algorithm.NonceSizeBytes];
            RandomSource.Fill(random);
            unprotectedHeaders[CoseHeaderLabels.InitializationVector] = CoseValue.FromByteString(
                random
            );
            return random;
        }

        if (
            parameters.BaseIv is not { } baseIv
            || parameters.PartialIv is not { } partialIv
            || !CosePartialIv.TryCreateNonce(
                baseIv.Span,
                partialIv.Span,
                algorithm.NonceSizeBytes,
                out var nonce
            )
        )
            throw new ArgumentException(
                "A Base IV and a Partial IV are given together, the Base IV exactly the nonce size of the content encryption algorithm and the Partial IV one byte to that size.",
                nameof(parameters)
            );

        unprotectedHeaders[CoseHeaderLabels.PartialInitializationVector] = CoseValue.FromByteString(
            partialIv.Span
        );
        return nonce;
    }

    /// <summary>
    /// Reads the nonce of an encrypted layer: its <c>IV</c>, or the nonce its <c>Partial IV</c> makes with the
    /// decrypting party's Base IV (RFC 9052 §3.1).
    /// </summary>
    /// <param name="body">The encrypted layer.</param>
    /// <param name="algorithm">The layer's content encryption algorithm.</param>
    /// <param name="baseIv">The decrypting party's Base IV, or <c>null</c> when it gives none.</param>
    /// <returns>The nonce.</returns>
    /// <exception cref="CoseException">The layer has no nonce of the size its algorithm needs.</exception>
    // See ADR-1737 decision 2.
    private static ReadOnlyMemory<byte> ReadNonce(
        ParsedCoseLayer body,
        AuthenticatedEncryptionAlgorithm algorithm,
        ReadOnlyMemory<byte>? baseIv
    )
    {
        if (
            body.Protected.TryGetValue(
                CoseHeaderLabels.PartialInitializationVector,
                out var partial
            )
            || body.Unprotected.TryGetValue(
                CoseHeaderLabels.PartialInitializationVector,
                out partial
            )
        )
            return ReadPartialIvNonce(partial, algorithm, baseIv);

        if (
            (
                body.Protected.TryGetValue(CoseHeaderLabels.InitializationVector, out var value)
                || body.Unprotected.TryGetValue(CoseHeaderLabels.InitializationVector, out value)
            )
            && value.TryGetByteString(out var nonce)
            && nonce.Length == algorithm.NonceSizeBytes
        )
            return nonce;

        throw new CoseException(
            CoseFailureCodes.InvalidHeader,
            "The message has no initialization vector of the size its algorithm needs."
        );
    }

    /// <summary>
    /// Makes the nonce of a layer's <c>Partial IV</c> with the decrypting party's Base IV (RFC 9052 §3.1).
    /// </summary>
    /// <param name="partial">The layer's <c>Partial IV</c> parameter.</param>
    /// <param name="algorithm">The layer's content encryption algorithm.</param>
    /// <param name="baseIv">The decrypting party's Base IV, or <c>null</c> when it gives none.</param>
    /// <returns>The nonce.</returns>
    /// <exception cref="CoseException">No Base IV is given, or the Base IV and the Partial IV make no nonce of the
    /// size the algorithm needs.</exception>
    // See ADR-1737 decision 2.
    private static byte[] ReadPartialIvNonce(
        CoseValue partial,
        AuthenticatedEncryptionAlgorithm algorithm,
        ReadOnlyMemory<byte>? baseIv
    )
    {
        if (baseIv is not { } contextIv)
            throw new CoseException(
                CoseFailureCodes.InvalidHeader,
                "The message carries a Partial IV, and the parameters give no Base IV."
            );

        if (
            !partial.TryGetByteString(out var partialIv)
            || !CosePartialIv.TryCreateNonce(
                contextIv.Span,
                partialIv.Span,
                algorithm.NonceSizeBytes,
                out var nonce
            )
        )
            throw new CoseException(
                CoseFailureCodes.InvalidHeader,
                "The Partial IV and the Base IV make no nonce of the size the message's algorithm needs."
            );

        return nonce;
    }

    private static byte[] Encrypt(
        AuthenticatedEncryptionAlgorithm algorithm,
        ReadOnlySpan<byte> contentKey,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext,
        byte[] structure
    )
    {
        var cipherTextSize = algorithm.GetCipherTextSizeBytes(plaintext.Length);
        var output = new byte[cipherTextSize + algorithm.AuthenticationTagSizeBytes];
        var cipherSpan = output.AsSpan(0, cipherTextSize);
        var tagSpan = output.AsSpan(cipherTextSize);
        algorithm.Encrypt(contentKey, nonce, plaintext, structure, cipherSpan, tagSpan);

        return output;
    }

    /// <summary>
    /// Decrypts the ciphertext with one content key and writes the plaintext to the caller's buffer when the
    /// authentication tag verifies.
    /// </summary>
    /// <param name="algorithm">The content encryption algorithm.</param>
    /// <param name="contentKey">The content key to try.</param>
    /// <param name="nonce">The initialization vector.</param>
    /// <param name="ciphertextAndTag">The ciphertext, followed by its authentication tag.</param>
    /// <param name="structure">The encoded <c>Enc_structure</c>, the additional authenticated data.</param>
    /// <param name="plaintext">The writer that receives the plaintext.</param>
    /// <typeparam name="TWriter">The type of the writer.</typeparam>
    /// <returns><c>true</c> when the content key decrypts the ciphertext.</returns>
    // Each try decrypts into a sensitive rental, so a key that fails writes nothing to the caller's buffer (ADR-1693).
    private static bool TryDecrypt<TWriter>(
        AuthenticatedEncryptionAlgorithm algorithm,
        ReadOnlySpan<byte> contentKey,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertextAndTag,
        byte[] structure,
        ref TWriter plaintext
    )
        where TWriter : IBufferWriter<byte>, allows ref struct
    {
        var cipherTextSize = ciphertextAndTag.Length - algorithm.AuthenticationTagSizeBytes;
        var plainTextSize = algorithm.GetMaxPlainTextSizeBytes(cipherTextSize);
        using var lease = BufferFactory.Rent(
            plainTextSize,
            isSensitive: true,
            out Span<byte> decrypted
        );

        int written;
        try
        {
            if (
                !algorithm.TryDecrypt(
                    contentKey,
                    nonce,
                    ciphertextAndTag[..cipherTextSize],
                    structure,
                    ciphertextAndTag[cipherTextSize..],
                    decrypted,
                    out written
                )
            )
                return false;
        }
        catch (Exception exception)
            when (exception is JoseException or CryptographicException or ArgumentException)
        {
            return false;
        }

        var destination = plaintext.GetSpan(written);
        decrypted[..written].CopyTo(destination);
        plaintext.Advance(written);
        return true;
    }
}
