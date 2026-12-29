// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Numerics;
using NCode.Cose.Keys;

namespace NCode.Cose.Messages;

/// <summary>
/// Decompresses a point of an EC2 COSE_Key whose y-coordinate is the sign bit (RFC 9053 §7.1.1), on the curves P-256,
/// P-384 and P-521, which all have a = −3 and a prime p ≡ 3 (mod 4), so y = (x³ − 3x + b)^((p + 1) / 4) mod p.
/// </summary>
// See ADR-1735.
internal static class CoseEcPoint
{
    /// <summary>
    /// The reason of a compressed point whose x-coordinate has no y-coordinate on its curve.
    /// </summary>
    private const string NotOnCurve = "The x-coordinate of a compressed point is not on its curve.";

    /// <summary>
    /// Gets the prime of the field of P-256.
    /// </summary>
    private static BigInteger P256 { get; } =
        Parse("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF");

    /// <summary>
    /// Gets the b coefficient of the curve P-256.
    /// </summary>
    private static BigInteger B256 { get; } =
        Parse("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B");

    /// <summary>
    /// Gets the prime of the field of P-384.
    /// </summary>
    private static BigInteger P384 { get; } =
        Parse(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF"
        );

    /// <summary>
    /// Gets the b coefficient of the curve P-384.
    /// </summary>
    private static BigInteger B384 { get; } =
        Parse(
            "B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF"
        );

    /// <summary>
    /// Gets the prime of the field of P-521.
    /// </summary>
    private static BigInteger P521 { get; } = BigInteger.Pow(2, 521) - 1;

    /// <summary>
    /// Gets the b coefficient of the curve P-521.
    /// </summary>
    private static BigInteger B521 { get; } =
        Parse(
            "0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E"
                + "937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00"
        );

    /// <summary>
    /// Computes the y-coordinate of a point from its x-coordinate and its sign bit.
    /// </summary>
    /// <param name="curve">The COSE identifier of the curve: P-256, P-384 or P-521.</param>
    /// <param name="x">The x-coordinate.</param>
    /// <param name="yIsOdd">The sign bit: <c>true</c> when y is odd.</param>
    /// <returns>The y-coordinate, as many bytes as the x-coordinate.</returns>
    /// <exception cref="CoseException">The curve is not one of the three, or x is not the x-coordinate of a point on
    /// it.</exception>
    public static byte[] Decompress(long curve, ReadOnlySpan<byte> x, bool yIsOdd)
    {
        var (p, b, size) = curve switch
        {
            CoseEllipticCurveIdentifiers.P256 => (P256, B256, 32),
            CoseEllipticCurveIdentifiers.P384 => (P384, B384, 48),
            CoseEllipticCurveIdentifiers.P521 => (P521, B521, 66),
            _ => throw Invalid("The curve of a compressed point is not P-256, P-384 or P-521."),
        };
        if (x.Length != size)
            throw Invalid("The x-coordinate of a compressed point is not the size of its curve.");

        var xValue = new BigInteger(x, isUnsigned: true, isBigEndian: true);
        if (xValue >= p)
            throw Invalid(NotOnCurve);

        var rightSide = ((BigInteger.ModPow(xValue, 3, p) - 3 * xValue + b) % p + p) % p;
        var y = BigInteger.ModPow(rightSide, (p + 1) / 4, p);
        if (y * y % p != rightSide)
            throw Invalid(NotOnCurve);

        if (!y.IsEven != yIsOdd)
            y = (p - y) % p;

        var bytes = new byte[size];
        var length = y.GetByteCount(isUnsigned: true);
        var destination = bytes.AsSpan(size - length);
        if (!y.TryWriteBytes(destination, out _, isUnsigned: true, isBigEndian: true))
            throw Invalid(NotOnCurve);
        return bytes;
    }

    /// <summary>
    /// Parses an unsigned big-endian hexadecimal number.
    /// </summary>
    /// <param name="hex">The digits.</param>
    /// <returns>The number.</returns>
    private static BigInteger Parse(string hex) =>
        BigInteger.Parse("0" + hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    /// <summary>
    /// Creates the exception of a compressed point that can't be read.
    /// </summary>
    /// <param name="message">The reason.</param>
    /// <returns>The exception, whose failure code is <c>invalid_header</c>.</returns>
    private static CoseException Invalid(string message) =>
        new(CoseFailureCodes.InvalidHeader, message);
}
