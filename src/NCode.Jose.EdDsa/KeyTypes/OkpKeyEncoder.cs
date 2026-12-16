// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;

namespace NCode.Jose.EdDsa.KeyTypes;

/// <summary>
/// Encodes and decodes OKP keys in the standard <c>SubjectPublicKeyInfo</c> (SPKI) and <c>PKCS#8</c> /
/// <c>OneAsymmetricKey</c> DER structures defined by RFC 8410 (X25519 OID <c>1.3.101.110</c>, X448 <c>1.3.101.111</c>,
/// Ed25519 <c>1.3.101.112</c>, Ed448 <c>1.3.101.113</c>). The PKCS#8 private key wraps the raw private key (the seed of
/// an Edwards curve, the scalar of a Montgomery curve) in a nested <c>OCTET STRING</c>.
/// </summary>
internal static class OkpKeyEncoder
{
    /// <summary>
    /// The DER identifier octet of a <c>SEQUENCE</c>, which is constructed (X.690 §8.9).
    /// </summary>
    private const byte SequenceTag = 0x30;

    /// <summary>
    /// The DER identifier octet of an <c>OCTET STRING</c>, which is primitive (X.690 §8.7).
    /// </summary>
    private const byte OctetStringTag = 0x04;

    /// <summary>
    /// The size of a DER tag and its short-form length, one octet each: no OKP private key is longer than 57 octets, so
    /// every length in its PKCS#8 is at most <see cref="MaxShortFormLength"/>.
    /// </summary>
    private const int HeaderSize = 2;

    /// <summary>
    /// The largest length that a DER length octet holds in the short form, 127; a longer content needs the long form
    /// (X.690 §8.1.3).
    /// </summary>
    private const int MaxShortFormLength = 0x7F;

    /// <summary>
    /// Gets the DER of the <c>OneAsymmetricKey</c> version that <see cref="WritePkcs8"/> writes, v1, the
    /// <c>INTEGER</c> 0 (RFC 5958 §2).
    /// </summary>
    private static ReadOnlySpan<byte> Version => [0x02, 0x01, 0x00];

    /// <summary>Writes the SPKI (<c>SubjectPublicKeyInfo</c>) DER for the raw public key to the buffer
    /// writer.</summary>
    public static void WriteSubjectPublicKeyInfo<TWriter>(
        OkpCurve curve,
        ReadOnlySpan<byte> publicKey,
        ref TWriter destination
    )
        where TWriter : IBufferWriter<byte>, allows ref struct
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(curve.Oid);
            }

            writer.WriteBitString(publicKey);
        }

        var length = writer.GetEncodedLength();
        var span = destination.GetSpan(length);
        var written = writer.Encode(span);
        destination.Advance(written);
    }

    /// <summary>
    /// Writes the PKCS#8 (<c>OneAsymmetricKey</c>) DER of the raw private key to the buffer writer. The key's octets
    /// are copied straight into <paramref name="destination"/>, so no other buffer holds them.
    /// </summary>
    /// <param name="curve">The curve of the key.</param>
    /// <param name="privateKey">The raw private key, of <see cref="OkpCurve.PrivateKeySize"/> bytes.</param>
    /// <param name="destination">The writer that receives the DER.</param>
    /// <typeparam name="TWriter">The type of the writer.</typeparam>
    /// <exception cref="ArgumentException"><paramref name="privateKey"/> is not the size of the curve's private
    /// keys.</exception>
    // AsnWriter keeps what it writes in a growable array of its own, which the collector can move, so only the algorithm
    // identifier, which holds no secret, goes through one (ADR-1693).
    public static void WritePkcs8<TWriter>(
        OkpCurve curve,
        scoped ReadOnlySpan<byte> privateKey,
        ref TWriter destination
    )
        where TWriter : IBufferWriter<byte>, allows ref struct
    {
        if (privateKey.Length != curve.PrivateKeySize)
        {
            throw new ArgumentException(
                "The private key is not the size of the curve's private keys.",
                nameof(privateKey)
            );
        }

        var algorithm = new AsnWriter(AsnEncodingRules.DER);
        using (algorithm.PushSequence())
        {
            algorithm.WriteObjectIdentifier(curve.Oid);
        }

        // The privateKey OCTET STRING holds an inner CurvePrivateKey ::= OCTET STRING of the key (RFC 8410 §7).
        var algorithmSize = algorithm.GetEncodedLength();
        var curvePrivateKeySize = HeaderSize + privateKey.Length;
        var contentSize = Version.Length + algorithmSize + HeaderSize + curvePrivateKeySize;
        Debug.Assert(
            contentSize <= MaxShortFormLength,
            "Every length of an OKP key's PKCS#8 fits in one octet."
        );

        var size = HeaderSize + contentSize;
        var span = destination.GetSpan(size)[..size];
        var offset = 0;
        span[offset++] = SequenceTag;
        span[offset++] = (byte)contentSize;
        Version.CopyTo(span[offset..]);
        offset += Version.Length;
        offset += algorithm.Encode(span[offset..]);
        span[offset++] = OctetStringTag;
        span[offset++] = (byte)curvePrivateKeySize;
        span[offset++] = OctetStringTag;
        span[offset++] = (byte)privateKey.Length;
        privateKey.CopyTo(span[offset..]);
        offset += privateKey.Length;
        Debug.Assert(offset == size, "The PKCS#8 fills the size computed for it.");
        destination.Advance(size);
    }

    /// <summary>Parses an SPKI DER into the curve and raw public key, or returns <c>false</c> when it is not a
    /// supported OKP key or is malformed.</summary>
    public static bool TryParseSubjectPublicKeyInfo(
        ReadOnlySpan<byte> spki,
        out OkpCurve? curve,
        out byte[]? publicKey
    )
    {
        curve = null;
        publicKey = null;
        try
        {
            var spkiBytes = spki.ToArray();
            var reader = new AsnReader(spkiBytes, AsnEncodingRules.DER);
            var sequence = reader.ReadSequence();
            var algorithm = sequence.ReadSequence();
            var oid = algorithm.ReadObjectIdentifier();
            if (algorithm.HasData || !OkpCurves.TryGetByOid(oid, out var info))
            {
                return false;
            }

            var key = sequence.ReadBitString(out var unusedBitCount);
            if (unusedBitCount != 0 || sequence.HasData || key.Length != info.PublicKeySize)
            {
                return false;
            }

            reader.ThrowIfNotEmpty();
            curve = info;
            publicKey = key;
            return true;
        }
        catch (AsnContentException)
        {
            return false;
        }
    }

    /// <summary>
    /// Reads a PKCS#8 DER into the curve and the raw private key, or returns <c>false</c> when it is malformed or not a
    /// supported OKP key. The key is read in place, as a slice of <paramref name="pkcs8"/>, so no copy of it is made.
    /// </summary>
    /// <param name="pkcs8">The PKCS#8 DER.</param>
    /// <param name="curve">When this method returns <c>true</c>, the curve of the key.</param>
    /// <param name="privateKey">When this method returns <c>true</c>, the raw private key, within
    /// <paramref name="pkcs8"/>.</param>
    /// <returns><c>true</c> when <paramref name="pkcs8"/> is the PKCS#8 of a supported OKP key.</returns>
    // AsnReader's members return each octet string as a new array, so the static AsnDecoder reads the DER (ADR-1693).
    // The version is read and not checked, so a OneAsymmetricKey v2, which may carry the public key after the private
    // key, is read too (RFC 5958 §2).
    public static bool TryReadPkcs8(
        ReadOnlySpan<byte> pkcs8,
        [NotNullWhen(true)] out OkpCurve? curve,
        out ReadOnlySpan<byte> privateKey
    )
    {
        curve = null;
        privateKey = default;
        try
        {
            AsnDecoder.ReadSequence(
                pkcs8,
                AsnEncodingRules.DER,
                out var contentOffset,
                out var contentLength,
                out _
            );
            var content = pkcs8.Slice(contentOffset, contentLength);

            _ = AsnDecoder.ReadInteger(content, AsnEncodingRules.DER, out var versionSize);
            content = content[versionSize..];

            AsnDecoder.ReadSequence(
                content,
                AsnEncodingRules.DER,
                out var algorithmOffset,
                out var algorithmLength,
                out var algorithmSize
            );
            var algorithm = content.Slice(algorithmOffset, algorithmLength);
            content = content[algorithmSize..];

            var oid = AsnDecoder.ReadObjectIdentifier(
                algorithm,
                AsnEncodingRules.DER,
                out var oidSize
            );
            if (oidSize != algorithm.Length || !OkpCurves.TryGetByOid(oid, out var info))
            {
                return false;
            }

            if (
                !AsnDecoder.TryReadPrimitiveOctetString(
                    content,
                    AsnEncodingRules.DER,
                    out var privateKeyOctets,
                    out _
                )
                || !AsnDecoder.TryReadPrimitiveOctetString(
                    privateKeyOctets,
                    AsnEncodingRules.DER,
                    out var key,
                    out var keySize
                )
                || keySize != privateKeyOctets.Length
                || key.Length != info.PrivateKeySize
            )
            {
                return false;
            }

            curve = info;
            privateKey = key;
            return true;
        }
        catch (AsnContentException)
        {
            return false;
        }
    }
}
