// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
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
    /// Builds a direct ECDH-ES recipient (RFC 9053 §6.3.1) and derives the content key into it. See ADR-1735.
    /// </summary>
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
        unprotectedHeaders[CoseHeaderLabels.EphemeralKey] = AgreeEphemeral(
            keyAgreement,
            recipientKey,
            sharedSecret
        );
        ecdh.DeriveKey(sharedSecret, salt.Span, context, contentKey);
        return new CoseLayerEntry(protectedBytes, unprotectedHeaders, []);
    }

    /// <summary>
    /// Agrees a shared secret with a new ephemeral key and returns its public half as a COSE_Key. See ADR-1735.
    /// </summary>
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
    /// Selects the caller's keys that may agree a shared secret with a direct ECDH recipient. See ADR-1735.
    /// </summary>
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
    /// Derives the content key of a direct ECDH-ES recipient with one of the caller's keys. See ADR-1735.
    /// </summary>
    private bool TryDeriveEcdhKey(
        CoseEcdhAlgorithm ecdh,
        ParsedCoseLayer recipient,
        SecretKey candidate,
        int contentAlgorithm,
        Span<byte> contentKey
    )
    {
        if (
            !recipient.Protected.TryGetValue(CoseHeaderLabels.EphemeralKey, out var value)
            && !recipient.Unprotected.TryGetValue(CoseHeaderLabels.EphemeralKey, out value)
        )
            throw new CoseException(
                CoseFailureCodes.InvalidHeader,
                "An ECDH-ES recipient carries no ephemeral key."
            );

        var peerKey = ReadEcdhPublicKey(value);
        var salt = CoseKdfContext.ReadSalt(recipient.Protected, recipient.Unprotected);
        var context = CoseKdfContext.Encode(
            contentAlgorithm,
            contentKey.Length * BitsPerByte,
            recipient.EffectiveProtected.Span,
            recipient.Protected,
            recipient.Unprotected
        );
        if (!ecdh.TryGetKeyAgreement(candidate, out var keyAgreement))
            return false;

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
    /// Reads the ephemeral public key of a recipient, an EC2 key's compressed point included. See ADR-1735.
    /// </summary>
    private SecretKey ReadEcdhPublicKey(CoseValue value)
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
                "The ephemeral key of a recipient is not a public key the package reads.",
                exception
            );
        }
    }

    /// <summary>
    /// Re-encodes an EC2 COSE_Key whose y is a sign bit with its full y (RFC 9053 §7.1.1). See ADR-1735.
    /// </summary>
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
