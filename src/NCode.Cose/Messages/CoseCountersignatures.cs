// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Formats.Cbor;
using NCode.Cose.Cbor;
using NCode.Cose.Options;

namespace NCode.Cose.Messages;

/// <summary>
/// Reads, writes and counts the countersignature header parameters of RFC 9338.
/// </summary>
// See ADR-1655.
internal static class CoseCountersignatures
{
    /// <summary>
    /// The message of the failure of a <c>Countersignature version 2</c> parameter that has neither of its shapes.
    /// </summary>
    public const string InvalidFullValueMessage =
        "The countersignature parameter is neither a COSE_Countersignature nor an array of them.";

    /// <summary>
    /// The message of the failure of a <c>Countersignature0 version 2</c> parameter that is not a byte string.
    /// </summary>
    public const string InvalidAbbreviatedValueMessage =
        "The countersignature0 parameter is not a byte string.";

    /// <summary>
    /// Determines whether a value has the shape of a <c>Countersignature version 2</c> parameter.
    /// </summary>
    /// <param name="value">The value.</param>
    /// <returns><c>true</c> when the value is one <c>COSE_Countersignature</c> or a non-empty array of them; otherwise,
    /// <c>false</c>.</returns>
    public static bool IsFullValue(CoseValue value) => TryGetFullParts(value, out _);

    /// <summary>
    /// Reads the full countersignatures of a layer.
    /// </summary>
    /// <param name="unprotected">The unprotected bucket of the layer.</param>
    /// <param name="options">The limits.</param>
    /// <returns>Each countersignature as a layer of its own, in order; none when the bucket has no label 11.</returns>
    /// <exception cref="CoseException">The value is not a countersignature or an array of them, or a countersignature's
    /// buckets are invalid.</exception>
    public static IReadOnlyList<ParsedCoseLayer> ReadFull(
        IReadOnlyDictionary<CoseLabel, CoseValue> unprotected,
        CoseOptions options
    )
    {
        if (!unprotected.TryGetValue(CoseHeaderLabels.Countersignature, out var value))
            return [];

        if (!TryGetFullParts(value, out var countersignatures))
            throw new CoseException(CoseFailureCodes.InvalidHeader, InvalidFullValueMessage);

        var layers = new List<ParsedCoseLayer>(countersignatures.Count);
        foreach (var parts in countersignatures)
        {
            var layer = ReadOne(parts, options);
            layers.Add(layer);
        }

        return layers;
    }

    /// <summary>
    /// Reads the abbreviated countersignature of a layer.
    /// </summary>
    /// <param name="unprotected">The unprotected bucket of the layer.</param>
    /// <returns>The signature of label 12, or <c>null</c> when the bucket has none.</returns>
    /// <exception cref="CoseException">The value is not a byte string.</exception>
    public static ReadOnlyMemory<byte>? ReadAbbreviated(
        IReadOnlyDictionary<CoseLabel, CoseValue> unprotected
    )
    {
        if (!unprotected.TryGetValue(CoseHeaderLabels.Countersignature0, out var value))
            return null;

        if (!value.TryGetByteString(out var signature))
            throw new CoseException(CoseFailureCodes.InvalidHeader, InvalidAbbreviatedValueMessage);

        return signature;
    }

    /// <summary>
    /// Writes the value of a <c>Countersignature version 2</c> parameter.
    /// </summary>
    /// <param name="entries">The countersignatures, at least one.</param>
    /// <returns>One <c>COSE_Countersignature</c> for one entry, otherwise an array of them.</returns>
    public static CoseValue WriteFull(IReadOnlyList<CoseLayerEntry> entries)
    {
        var writer = new CborWriter(CborConformanceMode.Strict);
        if (entries.Count == 1)
        {
            WriteOne(writer, entries[0]);
        }
        else
        {
            writer.WriteStartArray(entries.Count);
            foreach (var entry in entries)
                WriteOne(writer, entry);

            writer.WriteEndArray();
        }

        var encoded = writer.Encode();
        return CoseValue.FromEncodedValue(encoded);
    }

    /// <summary>
    /// Reads a standalone countersignature: one <c>COSE_Countersignature</c> under CBOR tag 19 (RFC 9338 §3.1).
    /// </summary>
    /// <param name="countersignature">The encoded standalone countersignature.</param>
    /// <param name="options">The limits.</param>
    /// <returns>The countersignature as a layer.</returns>
    /// <exception cref="CoseException">The input is untagged, carries another tag, is not one
    /// <c>COSE_Countersignature</c>, has bytes after it, exceeds a limit, or carries a countersignature of its
    /// own.</exception>
    // See ADR-1670 decision 1.
    public static ParsedCoseLayer ReadStandalone(
        ReadOnlyMemory<byte> countersignature,
        CoseOptions options
    )
    {
        CborGuard.CheckSize(countersignature, options);

        ReadOnlyMemory<byte> encoded;
        try
        {
            var reader = CborGuard.NewReader(countersignature);
            if (reader.PeekState() != CborReaderState.Tag)
            {
                throw new CoseException(
                    CoseFailureCodes.UntaggedMessage,
                    "The standalone countersignature carries no COSE_Countersignature tag."
                );
            }

            var tag = reader.ReadTag();
            if ((ulong)tag != CoseTags.Countersignature)
            {
                throw new CoseException(
                    CoseFailureCodes.UnsupportedMessageType,
                    "The standalone countersignature carries a tag other than the COSE_Countersignature tag."
                );
            }

            encoded = CborGuard.ReadValue(reader, options.MaxNestingDepth);
            if (reader.BytesRemaining != 0)
                throw CborGuard.Invalid("The input has bytes after the countersignature.");
        }
        catch (Exception exception) when (CborGuard.IsReaderException(exception))
        {
            throw CborGuard.Invalid("The standalone countersignature is malformed.", exception);
        }

        var value = CoseValue.FromEncodedValue(encoded);
        if (!value.TryGetArray(out var parts) || !IsOne(parts))
        {
            throw CborGuard.Invalid(
                "The standalone countersignature is not a COSE_Countersignature."
            );
        }

        var layer = ReadOne(parts, options);
        if (
            layer.Unprotected.ContainsKey(CoseHeaderLabels.Countersignature)
            || layer.Unprotected.ContainsKey(CoseHeaderLabels.Countersignature0)
        )
        {
            throw new CoseException(
                CoseFailureCodes.InvalidHeader,
                "A standalone countersignature carries a countersignature of its own."
            );
        }

        return layer;
    }

    /// <summary>
    /// Writes a standalone countersignature: one <c>COSE_Countersignature</c> under CBOR tag 19 (RFC 9338 §3.1).
    /// </summary>
    /// <param name="entry">The countersignature's protected bucket, unprotected bucket and signature.</param>
    /// <returns>The encoded standalone countersignature.</returns>
    // See ADR-1670 decision 1.
    public static byte[] WriteStandalone(CoseLayerEntry entry)
    {
        var writer = new CborWriter(CborConformanceMode.Strict);
        writer.WriteTag((CborTag)CoseTags.Countersignature);
        WriteOne(writer, entry);
        return writer.Encode();
    }

    /// <summary>
    /// Counts the countersignatures of a message: each full and abbreviated one of the body, of each signature and of
    /// each countersignature. Recipients count nothing.
    /// </summary>
    /// <param name="parsed">The parsed message.</param>
    /// <param name="options">The limits.</param>
    /// <returns>The number of countersignatures.</returns>
    public static int Count(ParsedCoseMessage parsed, CoseOptions options)
    {
        var count = CountLayer(parsed.Body, options);
        foreach (var signature in parsed.Signatures)
            count += CountLayer(signature, options);

        return count;
    }

    /// <summary>
    /// Counts the countersignatures of one layer: its abbreviated one, and each full one with its own count.
    /// </summary>
    /// <param name="layer">The layer.</param>
    /// <param name="options">The limits.</param>
    /// <returns>The number of countersignatures.</returns>
    private static int CountLayer(ParsedCoseLayer layer, CoseOptions options)
    {
        var count = 0;
        if (layer.Unprotected.ContainsKey(CoseHeaderLabels.Countersignature0))
            count++;

        var countersignatures = ReadFull(layer.Unprotected, options);
        foreach (var countersignature in countersignatures)
        {
            count++;
            count += CountLayer(countersignature, options);
        }

        return count;
    }

    /// <summary>
    /// Gets the elements of each <c>COSE_Countersignature</c> that a <c>Countersignature version 2</c> parameter holds.
    /// </summary>
    /// <param name="value">The value of the parameter.</param>
    /// <param name="countersignatures">The three elements of each countersignature, in order; none when the value has
    /// neither shape.</param>
    /// <returns><c>true</c> when the value is one <c>COSE_Countersignature</c> or a non-empty array of them; otherwise,
    /// <c>false</c>.</returns>
    private static bool TryGetFullParts(
        CoseValue value,
        out IReadOnlyList<IReadOnlyList<CoseValue>> countersignatures
    )
    {
        countersignatures = [];
        if (!value.TryGetArray(out var elements) || elements.Count == 0)
            return false;

        if (elements[0].TryGetByteString(out _))
        {
            if (!IsOne(elements))
                return false;

            countersignatures = [elements];
            return true;
        }

        var all = new List<IReadOnlyList<CoseValue>>(elements.Count);
        foreach (var element in elements)
        {
            if (!element.TryGetArray(out var parts) || !IsOne(parts))
                return false;

            all.Add(parts);
        }

        countersignatures = all;
        return true;
    }

    /// <summary>
    /// Determines whether the elements of an array are those of one <c>COSE_Countersignature</c>.
    /// </summary>
    /// <param name="parts">The elements.</param>
    /// <returns><c>true</c> when they are a byte string, a map and a byte string; otherwise, <c>false</c>.</returns>
    private static bool IsOne(IReadOnlyList<CoseValue> parts) =>
        parts.Count == 3
        && parts[0].TryGetByteString(out _)
        && parts[1].IsMap
        && parts[2].TryGetByteString(out _);

    /// <summary>
    /// Reads one <c>COSE_Countersignature</c> as a layer.
    /// </summary>
    /// <param name="parts">The three elements of the countersignature.</param>
    /// <param name="options">The limits.</param>
    /// <returns>The countersignature as a layer.</returns>
    /// <exception cref="CoseException">An element is not of its type, or a bucket is invalid.</exception>
    private static ParsedCoseLayer ReadOne(IReadOnlyList<CoseValue> parts, CoseOptions options)
    {
        if (!parts[0].TryGetByteString(out var protectedBytes))
        {
            throw new CoseException(
                CoseFailureCodes.InvalidHeader,
                "A countersignature's protected bucket is not a byte string."
            );
        }

        var protectedHeaders =
            protectedBytes.Length == 0
                ? FrozenDictionary<CoseLabel, CoseValue>.Empty
                : CborGuard.ReadRootMap(protectedBytes, options);

        var reader = CborGuard.NewReader(parts[1].EncodedValue);
        var unprotectedHeaders = CborGuard.ReadMap(reader, options.MaxNestingDepth);

        if (!parts[2].TryGetByteString(out var signature))
        {
            throw new CoseException(
                CoseFailureCodes.InvalidHeader,
                "A countersignature's signature is not a byte string."
            );
        }

        CoseHeaderPolicy.ValidateRead(protectedHeaders, unprotectedHeaders);

        return new ParsedCoseLayer
        {
            ProtectedBytes = protectedBytes,
            Protected = protectedHeaders,
            Unprotected = unprotectedHeaders,
            Third = signature,
        };
    }

    /// <summary>
    /// Writes one <c>COSE_Countersignature</c>.
    /// </summary>
    /// <param name="writer">The writer.</param>
    /// <param name="entry">The countersignature's protected bucket, unprotected bucket and signature.</param>
    private static void WriteOne(CborWriter writer, CoseLayerEntry entry)
    {
        writer.WriteStartArray(3);
        writer.WriteByteString(entry.ProtectedBytes);
        CborMapWriter.WriteMap(writer, entry.UnprotectedHeaders);
        writer.WriteByteString(entry.Third);
        writer.WriteEndArray();
    }
}
