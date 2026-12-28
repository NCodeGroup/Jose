// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Cbor;
using System.Security.Cryptography;

namespace NCode.Cose.Messages;

/// <summary>
/// Reads and writes the values of the X.509 header parameters of RFC 9360 §2: <c>x5chain</c> and <c>x5bag</c>, each one
/// DER certificate as a byte string or two or more in an array, and <c>x5t</c>, an array of a hash algorithm and the
/// hash of a DER certificate.
/// </summary>
// See ADR-1654 and ADR-1730.
internal static class CoseX509Headers
{
    /// <summary>
    /// A header parameter found in a layer, with the bucket that held it.
    /// </summary>
    /// <param name="Value">The value, or <c>null</c> when the layer has no such parameter.</param>
    /// <param name="IsProtected">Whether the protected bucket held the parameter.</param>
    public readonly record struct Located(CoseValue? Value, bool IsProtected);

    /// <summary>
    /// Finds a header parameter of a layer, in its protected bucket first.
    /// </summary>
    /// <param name="layer">The layer.</param>
    /// <param name="label">The label of the parameter.</param>
    /// <returns>The parameter's value and whether it is protected; the value is <c>null</c> when the layer has no
    /// such parameter.</returns>
    public static Located FindParameter(ParsedCoseLayer layer, CoseLabel label)
    {
        if (layer.Protected.TryGetValue(label, out var value))
            return new Located(value, true);

        var unprotected = layer.Unprotected.GetValueOrDefault(label);
        return new Located(unprotected, false);
    }

    /// <summary>
    /// The COSE hash algorithm identifier of SHA-256.
    /// </summary>
    public const long Sha256 = -16;

    /// <summary>
    /// The COSE hash algorithm identifier of SHA-384.
    /// </summary>
    public const long Sha384 = -43;

    /// <summary>
    /// The COSE hash algorithm identifier of SHA-512.
    /// </summary>
    public const long Sha512 = -44;

    /// <summary>
    /// Determines whether a value has the shape of an <c>x5chain</c> parameter.
    /// </summary>
    /// <param name="value">The value.</param>
    /// <returns><c>true</c> when the value is a byte string, or an array of two or more byte strings; otherwise,
    /// <c>false</c>.</returns>
    public static bool IsChain(CoseValue value)
    {
        if (value.TryGetByteString(out _))
            return true;

        if (!value.TryGetArray(out var elements) || elements.Count < 2)
            return false;

        foreach (var element in elements)
        {
            if (!element.TryGetByteString(out _))
                return false;
        }

        return true;
    }

    /// <summary>
    /// Determines whether a value has the shape of an <c>x5t</c> parameter.
    /// </summary>
    /// <param name="value">The value.</param>
    /// <returns><c>true</c> when the value is an array of a hash algorithm, an integer or text, and a byte string;
    /// otherwise, <c>false</c>.</returns>
    public static bool IsThumbprint(CoseValue value)
    {
        if (!value.TryGetArray(out var elements) || elements.Count != 2)
            return false;

        var algorithm = elements[0];
        if (!algorithm.TryGetInt64(out _) && !algorithm.TryGetTextString(out _))
            return false;

        return elements[1].TryGetByteString(out _);
    }

    /// <summary>
    /// Reads the certificates of an <c>x5chain</c> parameter whose shape <see cref="IsChain"/> accepted.
    /// </summary>
    /// <param name="value">The value.</param>
    /// <returns>The DER certificates in order, the end-entity certificate first.</returns>
    public static IReadOnlyList<ReadOnlyMemory<byte>> ReadChain(CoseValue value)
    {
        if (value.TryGetByteString(out var single))
            return [single];

        if (!value.TryGetArray(out var elements))
            return [];

        var certificates = new List<ReadOnlyMemory<byte>>(elements.Count);
        foreach (var element in elements)
        {
            if (element.TryGetByteString(out var certificate))
                certificates.Add(certificate);
        }

        return certificates;
    }

    /// <summary>
    /// Writes an <c>x5chain</c> parameter value.
    /// </summary>
    /// <param name="certificates">The DER certificates in order, the end-entity certificate first.</param>
    /// <returns>A byte string for one certificate, otherwise an array of byte strings.</returns>
    public static CoseValue CreateChain(IReadOnlyList<ReadOnlyMemory<byte>> certificates)
    {
        if (certificates.Count == 1)
            return CoseValue.FromByteString(certificates[0].Span);

        var writer = new CborWriter(CborConformanceMode.Strict);
        writer.WriteStartArray(certificates.Count);
        foreach (var certificate in certificates)
            writer.WriteByteString(certificate.Span);

        writer.WriteEndArray();
        var encoded = writer.Encode();
        return CoseValue.FromEncodedValue(encoded);
    }

    /// <summary>
    /// Writes the SHA-256 <c>x5t</c> parameter value of a certificate's hash.
    /// </summary>
    /// <param name="sha256Hash">The SHA-256 hash of the DER certificate.</param>
    /// <returns>An array of the SHA-256 identifier and <paramref name="sha256Hash"/>.</returns>
    public static CoseValue CreateThumbprintFromHash(ReadOnlySpan<byte> sha256Hash)
    {
        var writer = new CborWriter(CborConformanceMode.Strict);
        writer.WriteStartArray(2);
        writer.WriteInt64(Sha256);
        writer.WriteByteString(sha256Hash);
        writer.WriteEndArray();
        var encoded = writer.Encode();
        return CoseValue.FromEncodedValue(encoded);
    }

    /// <summary>
    /// Determines whether an <c>x5t</c> parameter value is the hash of a certificate.
    /// </summary>
    /// <param name="thumbprint">The <c>x5t</c> value.</param>
    /// <param name="certificate">The DER certificate.</param>
    /// <returns><c>true</c> when the value is an array of the SHA-256, SHA-384 or SHA-512 identifier and that hash of
    /// the certificate; otherwise, <c>false</c>.</returns>
    public static bool MatchesThumbprint(CoseValue thumbprint, ReadOnlySpan<byte> certificate)
    {
        if (!thumbprint.TryGetArray(out var elements) || elements.Count != 2)
            return false;

        if (!elements[0].TryGetInt64(out var algorithm))
            return false;

        if (!elements[1].TryGetByteString(out var expected))
            return false;

        byte[]? actual = algorithm switch
        {
            Sha256 => SHA256.HashData(certificate),
            Sha384 => SHA384.HashData(certificate),
            Sha512 => SHA512.HashData(certificate),
            _ => null,
        };

        return actual is not null && CryptographicOperations.FixedTimeEquals(expected.Span, actual);
    }
}
