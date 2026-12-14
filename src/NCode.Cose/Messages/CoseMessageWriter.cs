// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Cbor;
using NCode.Cose.Cbor;

namespace NCode.Cose.Messages;

/// <summary>
/// Writes the COSE message structures (RFC 9052 §2) in the deterministic encoding.
/// </summary>
// See ADR-1409.
internal static class CoseMessageWriter
{
    /// <summary>
    /// Writes a <c>COSE_Sign1</c> message.
    /// </summary>
    public static byte[] Sign1(
        ulong? tag,
        byte[] protectedBytes,
        IReadOnlyDictionary<CoseLabel, CoseValue> unprotectedHeaders,
        ReadOnlyMemory<byte>? content,
        byte[] signature
    )
    {
        var writer = Begin(tag, 4);
        WriteBody(writer, protectedBytes, unprotectedHeaders, content);
        writer.WriteByteString(signature);
        writer.WriteEndArray();
        return writer.Encode();
    }

    /// <summary>
    /// Writes a <c>COSE_Sign</c> message.
    /// </summary>
    public static byte[] Sign(
        ulong? tag,
        byte[] protectedBytes,
        IReadOnlyDictionary<CoseLabel, CoseValue> unprotectedHeaders,
        ReadOnlyMemory<byte>? content,
        IReadOnlyList<CoseLayerEntry> signatures
    )
    {
        var writer = Begin(tag, 4);
        WriteBody(writer, protectedBytes, unprotectedHeaders, content);
        WriteLayers(writer, signatures);
        writer.WriteEndArray();
        return writer.Encode();
    }

    /// <summary>
    /// Writes a <c>COSE_Mac0</c> message.
    /// </summary>
    public static byte[] Mac0(
        ulong? tag,
        byte[] protectedBytes,
        IReadOnlyDictionary<CoseLabel, CoseValue> unprotectedHeaders,
        ReadOnlyMemory<byte>? content,
        byte[] authenticationTag
    ) => Sign1(tag, protectedBytes, unprotectedHeaders, content, authenticationTag);

    /// <summary>
    /// Writes a <c>COSE_Mac</c> message.
    /// </summary>
    public static byte[] Mac(
        ulong? tag,
        byte[] protectedBytes,
        IReadOnlyDictionary<CoseLabel, CoseValue> unprotectedHeaders,
        ReadOnlyMemory<byte>? content,
        byte[] authenticationTag,
        IReadOnlyList<CoseLayerEntry> recipients
    )
    {
        var writer = Begin(tag, 5);
        WriteBody(writer, protectedBytes, unprotectedHeaders, content);
        writer.WriteByteString(authenticationTag);
        WriteLayers(writer, recipients);
        writer.WriteEndArray();
        return writer.Encode();
    }

    /// <summary>
    /// Writes a <c>COSE_Encrypt0</c> message.
    /// </summary>
    public static byte[] Encrypt0(
        ulong? tag,
        byte[] protectedBytes,
        IReadOnlyDictionary<CoseLabel, CoseValue> unprotectedHeaders,
        ReadOnlyMemory<byte>? ciphertext
    )
    {
        var writer = Begin(tag, 3);
        WriteBody(writer, protectedBytes, unprotectedHeaders, ciphertext);
        writer.WriteEndArray();
        return writer.Encode();
    }

    /// <summary>
    /// Writes a <c>COSE_Encrypt</c> message.
    /// </summary>
    public static byte[] Encrypt(
        ulong? tag,
        byte[] protectedBytes,
        IReadOnlyDictionary<CoseLabel, CoseValue> unprotectedHeaders,
        ReadOnlyMemory<byte>? ciphertext,
        IReadOnlyList<CoseLayerEntry> recipients
    )
    {
        var writer = Begin(tag, 4);
        WriteBody(writer, protectedBytes, unprotectedHeaders, ciphertext);
        WriteLayers(writer, recipients);
        writer.WriteEndArray();
        return writer.Encode();
    }

    /// <summary>
    /// Writes a parsed message again, changing only one unprotected header bucket (RFC 9338): every protected bucket,
    /// the content, the authenticator and the recipients keep their bytes.
    /// </summary>
    /// <param name="parsed">The parsed message.</param>
    /// <param name="signatureIndex">The position of the signature whose unprotected bucket changes, or <c>null</c> for
    /// the message body's.</param>
    /// <param name="layerUnprotected">The new unprotected bucket.</param>
    /// <returns>The encoded message, tagged when <paramref name="parsed"/> was.</returns>
    // See ADR-1655.
    public static byte[] Rewrite(
        ParsedCoseMessage parsed,
        int? signatureIndex,
        IReadOnlyDictionary<CoseLabel, CoseValue> layerUnprotected
    )
    {
        ulong? tag = null;
        if (parsed.IsTagged)
            tag = TagOf(parsed.MessageType);

        var protectedBytes = parsed.Body.ProtectedBytes.ToArray();
        var bodyUnprotected = signatureIndex is null ? layerUnprotected : parsed.Body.Unprotected;
        var authenticator = parsed.Authenticator.ToArray();
        var signatures = ToEntries(parsed.Signatures, signatureIndex, layerUnprotected);
        var recipients = ToEntries(parsed.Recipients, null, layerUnprotected);

        switch (parsed.MessageType)
        {
            case CoseMessageType.Sign1:
                return Sign1(tag, protectedBytes, bodyUnprotected, parsed.Content, authenticator);
            case CoseMessageType.Sign:
                return Sign(tag, protectedBytes, bodyUnprotected, parsed.Content, signatures);
            case CoseMessageType.Mac0:
                return Mac0(tag, protectedBytes, bodyUnprotected, parsed.Content, authenticator);
            case CoseMessageType.Mac:
                return Mac(
                    tag,
                    protectedBytes,
                    bodyUnprotected,
                    parsed.Content,
                    authenticator,
                    recipients
                );
            case CoseMessageType.Encrypt0:
                return Encrypt0(tag, protectedBytes, bodyUnprotected, parsed.Content);
            default:
                return Encrypt(tag, protectedBytes, bodyUnprotected, parsed.Content, recipients);
        }
    }

    /// <summary>
    /// Gets the CBOR tag of a message type.
    /// </summary>
    /// <param name="messageType">The message type.</param>
    /// <returns>The tag.</returns>
    private static ulong TagOf(CoseMessageType messageType) =>
        messageType switch
        {
            CoseMessageType.Sign => CoseTags.Sign,
            CoseMessageType.Sign1 => CoseTags.Sign1,
            CoseMessageType.Encrypt => CoseTags.Encrypt,
            CoseMessageType.Encrypt0 => CoseTags.Encrypt0,
            CoseMessageType.Mac => CoseTags.Mac,
            _ => CoseTags.Mac0,
        };

    /// <summary>
    /// Copies parsed layers as entries to write, replacing the unprotected bucket of one of them.
    /// </summary>
    /// <param name="layers">The parsed layers.</param>
    /// <param name="replacedIndex">The position of the layer whose unprotected bucket is replaced, or <c>null</c>.
    /// </param>
    /// <param name="replacement">The new unprotected bucket.</param>
    /// <returns>The entries.</returns>
    private static List<CoseLayerEntry> ToEntries(
        IReadOnlyList<ParsedCoseLayer> layers,
        int? replacedIndex,
        IReadOnlyDictionary<CoseLabel, CoseValue> replacement
    )
    {
        var entries = new List<CoseLayerEntry>(layers.Count);
        for (var index = 0; index < layers.Count; index++)
        {
            var entry = CoseLayerEntry.From(layers[index]);
            if (index == replacedIndex)
                entry = entry with { UnprotectedHeaders = replacement };

            entries.Add(entry);
        }

        return entries;
    }

    private static CborWriter Begin(ulong? tag, int arrayLength)
    {
        var writer = new CborWriter(CborConformanceMode.Strict);
        if (tag is { } value)
            writer.WriteTag((CborTag)value);

        writer.WriteStartArray(arrayLength);
        return writer;
    }

    private static void WriteLayers(CborWriter writer, IReadOnlyList<CoseLayerEntry> layers)
    {
        writer.WriteStartArray(layers.Count);
        foreach (var layer in layers)
        {
            writer.WriteStartArray(3);
            writer.WriteByteString(layer.ProtectedBytes);
            CborMapWriter.WriteMap(writer, layer.UnprotectedHeaders);
            writer.WriteByteString(layer.Third);
            writer.WriteEndArray();
        }

        writer.WriteEndArray();
    }

    private static void WriteBody(
        CborWriter writer,
        byte[] protectedBytes,
        IReadOnlyDictionary<CoseLabel, CoseValue> unprotectedHeaders,
        ReadOnlyMemory<byte>? content
    )
    {
        writer.WriteByteString(protectedBytes);
        CborMapWriter.WriteMap(writer, unprotectedHeaders);
        if (content is { } bytes)
            writer.WriteByteString(bytes.Span);
        else
            writer.WriteNull();
    }
}
