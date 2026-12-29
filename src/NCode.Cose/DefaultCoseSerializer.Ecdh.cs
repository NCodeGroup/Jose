// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Cose.Algorithms;
using NCode.Cose.Cbor;
using NCode.Cose.Keys;
using NCode.Cose.Messages;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Secrets;
using NCode.Secrets.Keys;

namespace NCode.Cose;

internal partial class DefaultCoseSerializer
{
    /// <summary>
    /// The label of the curve of an EC2 COSE_Key (RFC 9053 §7.1.1).
    /// </summary>
    private const long Ec2CurveLabel = -1;

    /// <summary>
    /// The label of the x-coordinate of an EC2 COSE_Key (RFC 9053 §7.1.1).
    /// </summary>
    private const long Ec2XLabel = -2;

    /// <summary>
    /// The label of the y-coordinate of an EC2 COSE_Key (RFC 9053 §7.1.1).
    /// </summary>
    private const long Ec2YLabel = -3;

    /// <summary>
    /// The CBOR simple value false, the sign bit of a compressed point that is even.
    /// </summary>
    private const byte CborFalse = 0xF4;

    /// <summary>
    /// The CBOR simple value true, the sign bit of a compressed point that is odd.
    /// </summary>
    private const byte CborTrue = 0xF5;

    /// <summary>
    /// The number of bits in a byte, to state a content key's size in bits.
    /// </summary>
    private const int BitsPerByte = 8;

    /// <summary>
    /// The size of the PartyU nonce an ECDH-SS recipient draws when the caller gives no salt and no nonce, in bytes.
    /// </summary>
    private const int StaticNonceSizeBytes = 64;

    /// <summary>
    /// Builds a direct ECDH-ES or ECDH-SS recipient (RFC 9053 §6.3) and derives the content key into it.
    /// </summary>
    /// <param name="recipient">The recipient to encrypt to.</param>
    /// <param name="ecdh">The ECDH-ES or ECDH-SS algorithm of the recipient.</param>
    /// <param name="contentAlgorithm">The identifier of the content algorithm, which the key derivation binds.</param>
    /// <param name="contentKey">The span that receives the derived content key; its length sets the key size.</param>
    /// <param name="parameterName">The name of the parameter that an <see cref="ArgumentException"/> reports.</param>
    /// <returns>
    /// The recipient's layer entry, with its ephemeral key or its static sender key and an empty ciphertext.
    /// </returns>
    // See ADR-1735 and ADR-1742.
    private CoseLayerEntry NewEcdhRecipientEntry(
        CoseRecipient recipient,
        CoseEcdhAlgorithm ecdh,
        int contentAlgorithm,
        Span<byte> contentKey,
        string parameterName
    )
    {
        var recipientHeaders = new CoseHeaderArgument(
            FrozenDictionary<CoseLabel, CoseValue>.Empty,
            recipient.UnprotectedHeaders,
            parameterName
        );
        CoseHeaderPolicy.ValidateWrite(recipientHeaders, Options.MaxNestingDepth);
        if (recipient.UnprotectedHeaders.ContainsKey(CoseHeaderLabels.EphemeralKey))
            throw new ArgumentException(
                "The ephemeral key header parameter is set by the library.",
                parameterName
            );

        if (
            recipient.UnprotectedHeaders.ContainsKey(CoseHeaderLabels.StaticKey)
            || recipient.UnprotectedHeaders.ContainsKey(CoseHeaderLabels.StaticKeyId)
        )
            throw new ArgumentException(
                "The static key and static key id header parameters are set by the library.",
                parameterName
            );

        var recipientKey = recipient.Credentials.SecretKey;
        if (!ecdh.TryGetKeyAgreement(recipientKey, out var keyAgreement))
            throw new ArgumentException(
                "No key agreement of the recipient algorithm accepts the recipient key.",
                parameterName
            );

        var unprotectedHeaders = new Dictionary<CoseLabel, CoseValue>(recipient.UnprotectedHeaders);
        if (
            recipientKey.KeyId is { Length: > 0 } keyId
            && !unprotectedHeaders.ContainsKey(CoseHeaderLabels.KeyId)
        )
        {
            var keyIdBytes = CoseKeyIdentifiers.GetBytes(keyId);
            unprotectedHeaders[CoseHeaderLabels.KeyId] = CoseValue.FromByteString(keyIdBytes);
        }

        var algorithm = CoseValue.FromInt64(recipient.Credentials.Algorithm.Identifier);
        var protectedHeaders = new Dictionary<CoseLabel, CoseValue>
        {
            [CoseHeaderLabels.Algorithm] = algorithm,
        };
        var protectedBytes = CborMapWriter.EncodeProtected(protectedHeaders);

        SecretKey? senderKey = null;
        if (ecdh.IsStatic)
            senderKey = AddStaticSender(
                recipient,
                ecdh,
                keyAgreement,
                unprotectedHeaders,
                parameterName
            );

        ReadOnlyMemory<byte> salt;
        byte[] context;
        try
        {
            salt = CoseKdfContext.ReadSalt(protectedHeaders, unprotectedHeaders);
            context = CoseKdfContext.Encode(
                contentAlgorithm,
                contentKey.Length * BitsPerByte,
                protectedBytes,
                protectedHeaders,
                unprotectedHeaders
            );
        }
        catch (CoseException exception)
        {
            throw new ArgumentException(
                "The salt, or a PartyU or PartyV header parameter, of the recipient has a type it may not have.",
                parameterName,
                exception
            );
        }

        var sharedSecretSize = keyAgreement.GetSharedSecretSizeBytes(recipientKey);
        using var sharedSecretLease = BufferFactory.Rent(
            sharedSecretSize,
            isSensitive: true,
            out Span<byte> sharedSecret
        );
        if (senderKey is null)
        {
            unprotectedHeaders[CoseHeaderLabels.EphemeralKey] = AgreeEphemeral(
                keyAgreement,
                recipientKey,
                sharedSecret
            );
        }
        else
        {
            AgreeStatic(keyAgreement, senderKey, recipientKey, sharedSecret, parameterName);
        }

        ecdh.DeriveKey(sharedSecret, salt.Span, context, contentKey);
        return new CoseLayerEntry(protectedBytes, unprotectedHeaders, []);
    }

    /// <summary>
    /// Builds an ECDH recipient with AES key wrap (RFC 9053 §6.4): derives a key-encryption key over a context that
    /// names the key wrap, and wraps the content key under it.
    /// </summary>
    /// <param name="recipient">The recipient to encrypt to.</param>
    /// <param name="ecdh">The ECDH algorithm of the recipient, which names a key wrap.</param>
    /// <param name="contentKey">The content key to wrap.</param>
    /// <param name="parameterName">The name of the parameter that an <see cref="ArgumentException"/> reports.</param>
    /// <returns>The recipient's layer entry, whose ciphertext is the wrapped content key.</returns>
    // See ADR-1736 and ADR-1743.
    private CoseLayerEntry NewEcdhKeyWrapRecipientEntry(
        CoseRecipient recipient,
        CoseEcdhAlgorithm ecdh,
        ReadOnlySpan<byte> contentKey,
        string parameterName
    )
    {
        var keyWrap = ecdh.KeyWrap
            ?? throw new InvalidOperationException("The ECDH algorithm wraps no key.");
        using var keyEncryptionKeyLease = BufferFactory.Rent(
            keyWrap.KeySizeBits / BitsPerByte,
            isSensitive: true,
            out Span<byte> keyEncryptionKey
        );
        var entry = NewEcdhRecipientEntry(
            recipient,
            ecdh,
            keyWrap.Identifier,
            keyEncryptionKey,
            parameterName
        );
        using var writer = BufferFactory.CreateContiguousBufferWriter(isSensitive: false);
        ecdh.WrapContentKey(SecretKeyFactory, keyEncryptionKey, contentKey, writer);
        return entry with { Third = writer.WrittenSpan.ToArray() };
    }

    /// <summary>
    /// Derives an ECDH recipient's key-encryption key with a candidate key and unwraps the content key; returns its
    /// size in bytes, or 0 when the candidate yields none.
    /// </summary>
    /// <param name="ecdh">The ECDH algorithm of the recipient, which names a key wrap.</param>
    /// <param name="recipient">The recipient layer to read.</param>
    /// <param name="candidate">The candidate key of the recipient.</param>
    /// <param name="senderKeys">The sender keys the caller accepts for an ECDH-SS recipient.</param>
    /// <param name="contentKey">The buffer that receives the unwrapped content key.</param>
    /// <returns>The content key size in bytes, or 0 when the candidate yields none.</returns>
    // See ADR-1736 and ADR-1743.
    private int UnwrapEcdhKey(
        CoseEcdhAlgorithm ecdh,
        ParsedCoseLayer recipient,
        SecretKey candidate,
        IReadOnlyCollection<SecretKey> senderKeys,
        Span<byte> contentKey
    )
    {
        if (ecdh.KeyWrap is not { } keyWrap)
            return 0;

        using var keyEncryptionKeyLease = BufferFactory.Rent(
            keyWrap.KeySizeBits / BitsPerByte,
            isSensitive: true,
            out Span<byte> keyEncryptionKey
        );
        if (
            !TryDeriveEcdhKey(
                ecdh,
                recipient,
                candidate,
                senderKeys,
                keyWrap.Identifier,
                keyEncryptionKey
            )
        )
            return 0;

        try
        {
            return ecdh.TryUnwrapContentKey(
                SecretKeyFactory,
                keyEncryptionKey,
                recipient.Third.Span,
                contentKey,
                out var written
            )
                ? written
                : 0;
        }
        catch (Exception exception) when (exception is JoseException or CryptographicException)
        {
            return 0;
        }
    }

    /// <summary>
    /// Checks the sender key of an ECDH-SS recipient and adds the headers that name it, and a PartyU nonce when the
    /// caller gave no salt and no nonce.
    /// </summary>
    /// <param name="recipient">The recipient to encrypt to.</param>
    /// <param name="ecdh">The ECDH-SS algorithm of the recipient.</param>
    /// <param name="keyAgreement">The key agreement that accepts the recipient's key.</param>
    /// <param name="unprotectedHeaders">The unprotected headers that receive the sender and the nonce.</param>
    /// <param name="parameterName">The name of the parameter that an <see cref="ArgumentException"/> reports.</param>
    /// <returns>The sender key.</returns>
    // See ADR-1742.
    private SecretKey AddStaticSender(
        CoseRecipient recipient,
        CoseEcdhAlgorithm ecdh,
        IEcdhKeyAgreement keyAgreement,
        Dictionary<CoseLabel, CoseValue> unprotectedHeaders,
        string parameterName
    )
    {
        var senderKey = recipient.SenderKey
            ?? throw new ArgumentException(
                "An ECDH-SS recipient needs a sender key.",
                parameterName
            );

        if (
            !ecdh.TryGetKeyAgreement(senderKey, out var senderAgreement)
            || !ReferenceEquals(senderAgreement, keyAgreement)
        )
            throw new ArgumentException(
                "The key agreement that accepts the recipient key does not accept the sender key.",
                parameterName
            );

        if (
            !unprotectedHeaders.ContainsKey(CoseHeaderLabels.Salt)
            && !unprotectedHeaders.ContainsKey(CoseHeaderLabels.PartyUNonce)
        )
        {
            var nonce = new byte[StaticNonceSizeBytes];
            RandomSource.Fill(nonce);
            unprotectedHeaders[CoseHeaderLabels.PartyUNonce] = CoseValue.FromByteString(nonce);
        }

        if (senderKey.KeyId is { Length: > 0 } keyId)
        {
            var keyIdBytes = CoseKeyIdentifiers.GetBytes(keyId);
            unprotectedHeaders[CoseHeaderLabels.StaticKeyId] = CoseValue.FromByteString(keyIdBytes);
        }
        else
        {
            var encoded = KeyConverter.WritePublicKey(senderKey);
            unprotectedHeaders[CoseHeaderLabels.StaticKey] = CoseValue.FromEncodedValue(encoded);
        }

        return senderKey;
    }

    /// <summary>
    /// Agrees a shared secret between the sender's static key and the recipient's key.
    /// </summary>
    /// <param name="keyAgreement">The key agreement that accepts both keys.</param>
    /// <param name="senderKey">The sender's static key.</param>
    /// <param name="recipientKey">The recipient's key.</param>
    /// <param name="sharedSecret">The span that receives the shared secret.</param>
    /// <param name="parameterName">The name of the parameter that an <see cref="ArgumentException"/> reports.</param>
    // See ADR-1742.
    private static void AgreeStatic(
        IEcdhKeyAgreement keyAgreement,
        SecretKey senderKey,
        SecretKey recipientKey,
        Span<byte> sharedSecret,
        string parameterName
    )
    {
        try
        {
            keyAgreement.Agree(senderKey, recipientKey, sharedSecret);
        }
        catch (Exception exception)
            when (exception
                    is JoseException
                        or CryptographicException
                        or ArgumentException
                        or InvalidOperationException
            )
        {
            throw new ArgumentException(
                "The sender key agrees no shared secret with the recipient key.",
                parameterName,
                exception
            );
        }
    }

    /// <summary>
    /// Agrees a shared secret with a new ephemeral key and returns its public half as a COSE_Key.
    /// </summary>
    /// <param name="keyAgreement">The key agreement that accepts the recipient's key.</param>
    /// <param name="recipientKey">The recipient's key.</param>
    /// <param name="sharedSecret">The span that receives the shared secret.</param>
    /// <returns>The ephemeral public key as an encoded COSE_Key.</returns>
    // See ADR-1735.
    private CoseValue AgreeEphemeral(
        IEcdhKeyAgreement keyAgreement,
        SecretKey recipientKey,
        Span<byte> sharedSecret
    )
    {
        using var writer = BufferFactory.CreateContiguousBufferWriter(isSensitive: false);
        keyAgreement.AgreeWithEphemeralKey(recipientKey, writer, sharedSecret);
        if (!SecretKeyTypeCatalog.TryGet(recipientKey.KeyType, out var descriptor))
            throw new InvalidOperationException(
                $"The key type '{recipientKey.KeyType}' is not registered, so its ephemeral key can't be read."
            );

        var ephemeralKey = descriptor.DeserializeKeyMaterial(
            default,
            SecretEncodings.Spki,
            writer.WrittenSpan
        );
        var encoded = KeyConverter.WritePublicKey(ephemeralKey);
        return CoseValue.FromEncodedValue(encoded);
    }

    /// <summary>
    /// Selects the caller's keys that may agree a shared secret with a direct ECDH recipient.
    /// </summary>
    /// <param name="recipient">The parsed recipient.</param>
    /// <param name="ecdh">The ECDH-ES algorithm of the recipient.</param>
    /// <param name="keys">The caller's keys.</param>
    /// <param name="clockSkew">The tolerance applied to the validity period of a key.</param>
    /// <returns>The keys that may be tried, in the caller's order.</returns>
    // See ADR-1735.
    private List<SecretKey> SelectEcdhKeys(
        ParsedCoseLayer recipient,
        CoseEcdhAlgorithm ecdh,
        IEnumerable<SecretKey> keys,
        TimeSpan clockSkew
    )
    {
        if (recipient.Third.Length != 0)
            throw CborGuard.Invalid("A direct recipient carries ciphertext.");

        return SelectKeys(
            recipient,
            ecdh.Name,
            ecdh.IsKeyCompatible,
            keys,
            SecretKeyUses.Encryption,
            clockSkew
        );
    }

    /// <summary>
    /// Derives the content key of a direct ECDH-ES or ECDH-SS recipient with one of the caller's keys.
    /// </summary>
    /// <param name="ecdh">The ECDH-ES or ECDH-SS algorithm of the recipient.</param>
    /// <param name="recipient">The parsed recipient.</param>
    /// <param name="candidate">The caller's key to try.</param>
    /// <param name="senderKeys">
    /// The sender keys the caller accepts for an ECDH-SS recipient that names its sender's static key by its key
    /// identifier.
    /// </param>
    /// <param name="contentAlgorithm">The identifier of the content algorithm, which the key derivation binds.</param>
    /// <param name="contentKey">The span that receives the derived content key; its length sets the key size.</param>
    /// <returns><see langword="true"/> when the key derived a content key; <see langword="false"/> when the candidate yields no content key.</returns>
    // See ADR-1735 and ADR-1742.
    private bool TryDeriveEcdhKey(
        CoseEcdhAlgorithm ecdh,
        ParsedCoseLayer recipient,
        SecretKey candidate,
        IReadOnlyCollection<SecretKey> senderKeys,
        int contentAlgorithm,
        Span<byte> contentKey
    )
    {
        var peerKey = ReadEcdhPeerKey(ecdh, recipient, senderKeys);
        if (peerKey is null || !ecdh.TryGetKeyAgreement(candidate, out var keyAgreement))
            return false;

        var salt = CoseKdfContext.ReadSalt(recipient.Protected, recipient.Unprotected);
        var context = CoseKdfContext.Encode(
            contentAlgorithm,
            contentKey.Length * BitsPerByte,
            recipient.EffectiveProtected.Span,
            recipient.Protected,
            recipient.Unprotected
        );

        try
        {
            var sharedSecretSize = keyAgreement.GetSharedSecretSizeBytes(candidate);
            using var sharedSecretLease = BufferFactory.Rent(
                sharedSecretSize,
                isSensitive: true,
                out Span<byte> sharedSecret
            );
            keyAgreement.Agree(candidate, peerKey, sharedSecret);
            ecdh.DeriveKey(sharedSecret, salt.Span, context, contentKey);
            return true;
        }
        catch (Exception exception)
            when (exception
                    is JoseException
                        or CryptographicException
                        or ArgumentException
                        or InvalidOperationException
            )
        {
            return false;
        }
    }

    /// <summary>
    /// Reads the public key of the peer of a direct ECDH recipient: the ephemeral key of an ECDH-ES recipient, or the
    /// static key of the sender of an ECDH-SS recipient.
    /// </summary>
    /// <param name="ecdh">The ECDH-ES or ECDH-SS algorithm of the recipient.</param>
    /// <param name="recipient">The parsed recipient.</param>
    /// <param name="senderKeys">The sender keys the caller accepts, searched by key identifier.</param>
    /// <returns>The peer's public key, or <see langword="null"/> when no accepted sender key has the key identifier.</returns>
    // See ADR-1742.
    private SecretKey? ReadEcdhPeerKey(
        CoseEcdhAlgorithm ecdh,
        ParsedCoseLayer recipient,
        IReadOnlyCollection<SecretKey> senderKeys
    )
    {
        if (!ecdh.IsStatic)
        {
            if (
                !TryGetRecipientHeader(
                    recipient,
                    CoseHeaderLabels.EphemeralKey,
                    out var ephemeralKey
                )
            )
                throw new CoseException(
                    CoseFailureCodes.InvalidHeader,
                    "An ECDH-ES recipient carries no ephemeral key."
                );

            return ReadEcdhPublicKey(ephemeralKey, "ephemeral key");
        }

        var hasStaticKey = TryGetRecipientHeader(
            recipient,
            CoseHeaderLabels.StaticKey,
            out var staticKey
        );
        var hasStaticKeyId = TryGetRecipientHeader(
            recipient,
            CoseHeaderLabels.StaticKeyId,
            out var staticKeyId
        );
        if (hasStaticKey == hasStaticKeyId)
            throw new CoseException(
                CoseFailureCodes.InvalidHeader,
                "An ECDH-SS recipient carries not exactly one of a static key and a static key id."
            );

        // See ADR-1743 decision 5: a key-encryption key only wraps a random content key, so it may repeat.
        if (
            !ecdh.SupportsKeyWrapping
            && !TryGetRecipientHeader(recipient, CoseHeaderLabels.Salt, out _)
            && !TryGetRecipientHeader(recipient, CoseHeaderLabels.PartyUNonce, out _)
        )
            throw new CoseException(
                CoseFailureCodes.InvalidHeader,
                "An ECDH-SS recipient carries neither a salt nor a PartyU nonce."
            );

        if (staticKey is not null)
            return ReadEcdhPublicKey(staticKey, "static key");

        if (staticKeyId is null || !staticKeyId.TryGetByteString(out var keyIdBytes))
            throw new CoseException(
                CoseFailureCodes.InvalidHeader,
                "The static key id of a recipient is not a byte string."
            );

        return FindSenderKey(ecdh, senderKeys, keyIdBytes.Span);
    }

    /// <summary>
    /// Reads a header parameter of a recipient from its protected bucket or else its unprotected bucket.
    /// </summary>
    /// <param name="recipient">The parsed recipient.</param>
    /// <param name="label">The label of the header parameter.</param>
    /// <param name="value">The value of the header parameter, when the recipient carries it.</param>
    /// <returns><see langword="true"/> when the recipient carries the header parameter.</returns>
    // See ADR-1742.
    private static bool TryGetRecipientHeader(
        ParsedCoseLayer recipient,
        CoseLabel label,
        [NotNullWhen(true)] out CoseValue? value
    ) =>
        recipient.Protected.TryGetValue(label, out value)
        || recipient.Unprotected.TryGetValue(label, out value);

    /// <summary>
    /// Finds the accepted sender key that has a key identifier.
    /// </summary>
    /// <param name="ecdh">The ECDH-SS algorithm of the recipient.</param>
    /// <param name="senderKeys">The sender keys the caller accepts.</param>
    /// <param name="keyId">The key identifier the recipient names.</param>
    /// <returns>The first accepted sender key that has the key identifier and suits the algorithm, if any.</returns>
    // See ADR-1742.
    private static SecretKey? FindSenderKey(
        CoseEcdhAlgorithm ecdh,
        IReadOnlyCollection<SecretKey> senderKeys,
        ReadOnlySpan<byte> keyId
    )
    {
        foreach (var senderKey in senderKeys)
        {
            if (senderKey.KeyId is not { Length: > 0 } senderKeyId)
                continue;

            var senderKeyIdBytes = CoseKeyIdentifiers.GetBytes(senderKeyId);
            if (senderKeyIdBytes.AsSpan().SequenceEqual(keyId) && ecdh.IsKeyCompatible(senderKey))
                return senderKey;
        }

        return null;
    }

    /// <summary>
    /// Reads the ephemeral or static public key of a recipient, an EC2 key's compressed point included.
    /// </summary>
    /// <param name="value">The value of the ephemeral key or static key header parameter.</param>
    /// <param name="parameter">The name of the header parameter, for the failure message.</param>
    /// <returns>The public key.</returns>
    // See ADR-1735 and ADR-1742.
    private SecretKey ReadEcdhPublicKey(CoseValue value, string parameter)
    {
        try
        {
            var map = CborGuard.ReadRootMap(value.EncodedValue, Options);
            var encoded = value.EncodedValue;
            if (
                map.TryGetValue(CoseKeyParameterLabels.KeyType, out var keyType)
                && keyType.TryGetInt64(out var keyTypeValue)
                && keyTypeValue == CoseKeyTypeIdentifiers.Ec2
                && map.TryGetValue(Ec2YLabel, out var y)
                && y.EncodedValue.Span is [CborFalse or CborTrue]
            )
                encoded = DecompressPoint(map, y.EncodedValue.Span[0] == CborTrue);

            return KeyConverter.ReadPublicKey(encoded);
        }
        catch (CoseException exception)
        {
            throw new CoseException(
                CoseFailureCodes.InvalidHeader,
                $"The {parameter} of a recipient is not a public key the package reads.",
                exception
            );
        }
    }

    /// <summary>
    /// Re-encodes an EC2 COSE_Key whose y is a sign bit with its full y (RFC 9053 §7.1.1).
    /// </summary>
    /// <param name="map">The members of the compressed COSE_Key.</param>
    /// <param name="yIsOdd">Whether the sign bit says the y-coordinate is odd.</param>
    /// <returns>The encoded COSE_Key with the full y-coordinate.</returns>
    // See ADR-1735.
    private static byte[] DecompressPoint(
        IReadOnlyDictionary<CoseLabel, CoseValue> map,
        bool yIsOdd
    )
    {
        if (
            !map.TryGetValue(Ec2CurveLabel, out var curve)
            || !curve.TryGetInt64(out var curveValue)
            || !map.TryGetValue(Ec2XLabel, out var x)
            || !x.TryGetByteString(out var xBytes)
        )
            throw new CoseException(
                CoseFailureCodes.InvalidHeader,
                "A compressed point names no curve or no x-coordinate."
            );

        var yBytes = CoseEcPoint.Decompress(curveValue, xBytes.Span, yIsOdd);
        var decompressed = new Dictionary<CoseLabel, CoseValue>(map)
        {
            [Ec2YLabel] = CoseValue.FromByteString(yBytes),
        };
        return CborMapWriter.EncodeMap(decompressed);
    }
}
