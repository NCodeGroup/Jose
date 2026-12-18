// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace NCode.Jose.EdDsa.Math;

// ADR-1390 decision 2, as ADR-1704 and ADR-1705 amend it, sets which of these operations run in constant time.
/// <summary>
/// Points on the edwards448 Edwards curve <c>x^2 + y^2 = 1 + d*x^2*y^2</c> (untwisted, <c>a = 1</c>, <c>d = -39081</c>)
/// in extended homogeneous coordinates <c>(X : Y : Z : T)</c>. Point addition and doubling use branch-free field
/// operations. Multiplication by a secret scalar is constant-time: the base point's goes through a precomputed table
/// read with masked selects, and any other point's through a double-and-add-always ladder with masked selects. The
/// double-scalar multiplication that verification uses and point decoding operate only on public values and may
/// branch. Clean-room implementation of the group defined by RFC 8032 §5.2.
/// </summary>
internal struct Ge448
{
    public const int EncodedSize = 57;

    private const MethodImplOptions Opt =
        MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization;

    /// <summary>
    /// The number of signed radix-16 digits of a scalar below <c>2^448</c>: two for each of its 56 low bytes, and one
    /// for the final carry.
    /// </summary>
    private const int BaseDigitCount = 113;

    /// <summary>
    /// The number of rows of the fixed-base table, one for each pair of signed radix-16 digits.
    /// </summary>
    private const int BaseRowCount = 57;

    /// <summary>
    /// The number of entries in each row of the fixed-base table: the multiples 1 to 8 of the row's base, one for each
    /// nonzero magnitude of a signed radix-16 digit.
    /// </summary>
    private const int BaseRowWidth = 8;

    /// <summary>
    /// The number of digits of a 456-bit scalar's width-5 non-adjacent form, at most 457.
    /// </summary>
    private const int NafLength = 457;

    // Curve constant d = -39081.
    private static Fe448 D { get; } = Fe448.Neg(Fe448.FromUInt64(39081));

    public static Ge448 Identity =>
        new()
        {
            _x = Fe448.Zero,
            _y = Fe448.One,
            _z = Fe448.One,
            _t = Fe448.Zero,
        };

    /// <summary>The edwards448 base point B (generator), per RFC 8032 §5.2.</summary>
    public static Ge448 Base { get; } = ComputeBase();

    /// <summary>
    /// Gets the fixed-base table: 57 rows of 8 points, where entry <c>8 * i + j</c> holds <c>(j + 1) * 256^i * B</c>.
    /// <see cref="ScalarMultBase"/> reads a whole row for each signed radix-16 digit, so its memory accesses don't
    /// depend on the digit.
    /// </summary>
    private static Ge448[] BaseTable { get; } = ComputeBaseTable();

    /// <summary>
    /// Gets the odd multiples <c>B, 3B, ..., 15B</c>, which <see cref="DoubleScalarMultVartime"/> adds for the digits
    /// of the base point's scalar.
    /// </summary>
    private static Ge448[] BaseOddMultiples { get; } = ComputeBaseOddMultiples();

    // Compressed base-point encoding (little-endian y with x even), RFC 8032 §5.2.
    private static ReadOnlySpan<byte> BaseEncoding =>
        [
            0x14,
            0xFA,
            0x30,
            0xF2,
            0x5B,
            0x79,
            0x08,
            0x98,
            0xAD,
            0xC8,
            0xD7,
            0x4E,
            0x2C,
            0x13,
            0xBD,
            0xFD,
            0xC4,
            0x39,
            0x7C,
            0xE6,
            0x1C,
            0xFF,
            0xD3,
            0x3A,
            0xD7,
            0xC2,
            0xA0,
            0x05,
            0x1E,
            0x9C,
            0x78,
            0x87,
            0x40,
            0x98,
            0xA3,
            0x6C,
            0x73,
            0x73,
            0xEA,
            0x4B,
            0x62,
            0xC7,
            0xC9,
            0x56,
            0x37,
            0x20,
            0x76,
            0x88,
            0x24,
            0xBC,
            0xB6,
            0x6E,
            0x71,
            0x46,
            0x3F,
            0x69,
            0x00,
        ];

    private Fe448 _x;
    private Fe448 _y;
    private Fe448 _z;
    private Fe448 _t;

    private static Ge448 ComputeBase()
    {
        if (!TryFromBytes(BaseEncoding, out var point))
        {
            throw new InvalidOperationException("Failed to decode the Ed448 base point.");
        }

        return point;
    }

    /// <summary>
    /// Computes <see cref="BaseTable"/> from <see cref="Base"/>: each row's first eight multiples, then eight doublings
    /// to the next row's base.
    /// </summary>
    /// <returns>The 456 entries of the table, row by row.</returns>
    private static Ge448[] ComputeBaseTable()
    {
        var table = new Ge448[BaseRowCount * BaseRowWidth];
        var rowBase = Base;
        for (var row = 0; row < BaseRowCount; row++)
        {
            var multiple = rowBase;
            table[row * BaseRowWidth] = multiple;
            for (var column = 1; column < BaseRowWidth; column++)
            {
                multiple = Add(multiple, rowBase);
                table[(row * BaseRowWidth) + column] = multiple;
            }

            for (var doubling = 0; doubling < 8; doubling++)
            {
                rowBase = Dbl(rowBase);
            }
        }

        return table;
    }

    /// <summary>
    /// Computes <see cref="BaseOddMultiples"/> from <see cref="Base"/>.
    /// </summary>
    /// <returns>The points <c>B, 3B, ..., 15B</c>.</returns>
    private static Ge448[] ComputeBaseOddMultiples()
    {
        var multiples = new Ge448[8];
        ComputeOddMultiples(Base, multiples);
        return multiples;
    }

    // Unified addition for a = 1 (add-2008-hwcd), using d (not 2d) and Z1*Z2 (not doubled).
    [MethodImpl(Opt)]
    public static Ge448 Add(in Ge448 p, in Ge448 q)
    {
        var a = Fe448.Mul(p._x, q._x);
        var b = Fe448.Mul(p._y, q._y);
        var dpt = Fe448.Mul(D, p._t);
        var c = Fe448.Mul(dpt, q._t);
        var d = Fe448.Mul(p._z, q._z);
        var xySumP = Fe448.Add(p._x, p._y);
        var xySumQ = Fe448.Add(q._x, q._y);
        var xyProduct = Fe448.Mul(xySumP, xySumQ);
        var xyProductMinusA = Fe448.Sub(xyProduct, a);
        var e = Fe448.Sub(xyProductMinusA, b);
        var f = Fe448.Sub(d, c);
        var g = Fe448.Add(d, c);
        var h = Fe448.Sub(b, a);
        return new Ge448
        {
            _x = Fe448.Mul(e, f),
            _y = Fe448.Mul(g, h),
            _t = Fe448.Mul(e, h),
            _z = Fe448.Mul(f, g),
        };
    }

    // Doubling for a = 1 (dbl-2008-hwcd).
    [MethodImpl(Opt)]
    public static Ge448 Dbl(in Ge448 p)
    {
        var a = Fe448.Sqr(p._x);
        var b = Fe448.Sqr(p._y);
        var zSquared = Fe448.Sqr(p._z);
        var c = Fe448.Add(zSquared, zSquared);
        var xySum = Fe448.Add(p._x, p._y);
        var xySquared = Fe448.Sqr(xySum);
        var xySquaredMinusA = Fe448.Sub(xySquared, a);
        var e = Fe448.Sub(xySquaredMinusA, b);
        var g = Fe448.Add(a, b);
        var f = Fe448.Sub(g, c);
        var h = Fe448.Sub(a, b);
        return new Ge448
        {
            _x = Fe448.Mul(e, f),
            _y = Fe448.Mul(g, h),
            _t = Fe448.Mul(e, h),
            _z = Fe448.Mul(f, g),
        };
    }

    [MethodImpl(Opt)]
    public static Ge448 Neg(in Ge448 p) =>
        new()
        {
            _x = Fe448.Neg(p._x),
            _y = p._y,
            _z = p._z,
            _t = Fe448.Neg(p._t),
        };

    [MethodImpl(Opt)]
    public static void CMov(ref Ge448 r, in Ge448 a, ulong move)
    {
        Fe448.CMov(ref r._x, a._x, move);
        Fe448.CMov(ref r._y, a._y, move);
        Fe448.CMov(ref r._z, a._z, move);
        Fe448.CMov(ref r._t, a._t, move);
    }

    /// <summary>
    /// Computes <c>[scalar] * point</c> in constant time with a double-and-add-always ladder (the schedule is
    /// independent of the scalar).
    /// </summary>
    /// <param name="scalar">The little-endian scalar, which may be secret.</param>
    /// <param name="point">The point to multiply.</param>
    /// <returns>The product <c>[scalar] * point</c>.</returns>
    public static Ge448 ScalarMult(ReadOnlySpan<byte> scalar, in Ge448 point)
    {
        var r = Identity;
        var bits = scalar.Length * 8;
        for (var i = bits - 1; i >= 0; i--)
        {
            r = Dbl(r);
            var sum = Add(r, point);
            var bit = (ulong)((scalar[i >> 3] >> (i & 7)) & 1);
            CMov(ref r, sum, bit);
        }

        return r;
    }

    /// <summary>
    /// Computes <c>[scalar] * B</c> for the base point in constant time, from the precomputed table of multiples of
    /// <c>B</c>: 113 additions of entries chosen by masked selects and four doublings.
    /// </summary>
    /// <param name="scalar">
    /// The 57-byte little-endian scalar, which may be secret. Its last byte must be zero, as it is for a clamped private
    /// scalar and for a scalar reduced modulo <c>L</c>.
    /// </param>
    /// <returns>The product <c>[scalar] * B</c>.</returns>
    public static Ge448 ScalarMultBase(ReadOnlySpan<byte> scalar)
    {
        Debug.Assert(scalar[EncodedSize - 1] == 0, "The scalar's last byte must be zero.");
        Span<sbyte> digits = stackalloc sbyte[BaseDigitCount];
        try
        {
            ToSignedRadix16(scalar, digits);

            // [scalar] * B = 16 * (sum of the odd digits' terms) + (sum of the even digits' terms), where digit i
            // takes row i / 2 of the table.
            var odd = AddBaseDigits(Identity, digits, 1);
            for (var doubling = 0; doubling < 4; doubling++)
            {
                odd = Dbl(odd);
            }

            return AddBaseDigits(odd, digits, 0);
        }
        finally
        {
            var digitBytes = MemoryMarshal.AsBytes(digits);
            CryptographicOperations.ZeroMemory(digitBytes);
        }
    }

    /// <summary>
    /// Computes <c>[a] * point + [b] * B</c> in variable time, for public scalars and points only, such as a
    /// signature's verification uses: its branches and memory accesses depend on the scalars. Each scalar is recoded
    /// into its width-5 non-adjacent form, so the sum takes at most 457 doublings and about 150 additions of
    /// precomputed odd multiples for scalars below <c>2^448</c>.
    /// </summary>
    /// <param name="a">The 57-byte little-endian scalar that multiplies <paramref name="point"/>, a public value.</param>
    /// <param name="point">The point to multiply, a public value.</param>
    /// <param name="b">The 57-byte little-endian scalar that multiplies the base point, a public value.</param>
    /// <returns>The sum <c>[a] * point + [b] * B</c>.</returns>
    public static Ge448 DoubleScalarMultVartime(
        ReadOnlySpan<byte> a,
        in Ge448 point,
        ReadOnlySpan<byte> b
    )
    {
        Span<sbyte> aDigits = stackalloc sbyte[NafLength];
        Span<sbyte> bDigits = stackalloc sbyte[NafLength];
        ToWidth5Naf(a, aDigits);
        ToWidth5Naf(b, bDigits);

        Span<Ge448> pointMultiples = stackalloc Ge448[8];
        ComputeOddMultiples(point, pointMultiples);
        ReadOnlySpan<Ge448> baseMultiples = BaseOddMultiples;

        var top = NafLength - 1;
        while (top >= 0 && aDigits[top] == 0 && bDigits[top] == 0)
        {
            top--;
        }

        var r = Identity;
        for (var i = top; i >= 0; i--)
        {
            r = Dbl(r);
            r = AddNafDigit(r, pointMultiples, aDigits[i]);
            r = AddNafDigit(r, baseMultiples, bDigits[i]);
        }

        return r;
    }

    /// <summary>
    /// Recodes a 57-byte little-endian scalar whose last byte is zero into 113 signed radix-16 digits <c>e[i]</c>, the
    /// first 112 in <c>[-8, 8]</c> and the last 0 or 1, with <c>scalar = sum of e[i] * 16^i</c>. The carry is computed
    /// with an arithmetic shift, so no branch depends on the scalar.
    /// </summary>
    /// <param name="scalar">The 57-byte little-endian scalar, whose last byte is zero.</param>
    /// <param name="digits">The 113 digits, least significant first.</param>
    private static void ToSignedRadix16(ReadOnlySpan<byte> scalar, Span<sbyte> digits)
    {
        for (var i = 0; i < EncodedSize - 1; i++)
        {
            digits[2 * i] = (sbyte)(scalar[i] & 15);
            digits[(2 * i) + 1] = (sbyte)((scalar[i] >> 4) & 15);
        }

        var carry = 0;
        for (var i = 0; i < BaseDigitCount - 1; i++)
        {
            var digit = digits[i] + carry;
            carry = (digit + 8) >> 4;
            digits[i] = (sbyte)(digit - (carry << 4));
        }

        digits[BaseDigitCount - 1] = (sbyte)carry;
    }

    /// <summary>
    /// Adds <c>digits[i] * 256^(i / 2) * B</c> to <paramref name="r"/> for every second digit, starting at digit
    /// <paramref name="first"/>, in constant time. Kept out of line, so its caller inlines no copy of
    /// <see cref="Add(in Ge448, in Ge448)"/>'s field multiplications.
    /// </summary>
    /// <param name="r">The point to add to.</param>
    /// <param name="digits">The 113 signed radix-16 digits of the scalar, each in <c>[-8, 8]</c>.</param>
    /// <param name="first">The first digit to add, 0 for the even digits or 1 for the odd ones.</param>
    /// <returns>The sum of <paramref name="r"/> and the chosen digits' terms.</returns>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static Ge448 AddBaseDigits(in Ge448 r, ReadOnlySpan<sbyte> digits, int first)
    {
        var sum = r;
        for (var i = first; i < digits.Length; i += 2)
        {
            var entry = SelectBase(i / 2, digits[i]);
            sum = Add(sum, entry);
        }

        return sum;
    }

    /// <summary>
    /// Returns <c>digit * 256^row * B</c> for a digit in <c>[-8, 8]</c>. It reads every entry of the row with a masked
    /// select and negates the result with another, so neither its branches nor its memory accesses depend on the digit.
    /// </summary>
    /// <param name="row">The row of the fixed-base table, in <c>[0, 56]</c>.</param>
    /// <param name="digit">The signed digit, in <c>[-8, 8]</c>, which may be secret.</param>
    /// <returns>The point <c>digit * 256^row * B</c>.</returns>
    private static Ge448 SelectBase(int row, sbyte digit)
    {
        var sign = digit >> 31;
        var magnitude = (ulong)((digit ^ sign) - sign);
        var negative = (ulong)(sign & 1);
        var entries = BaseTable.AsSpan(row * BaseRowWidth, BaseRowWidth);
        var result = Identity;
        for (var j = 0; j < BaseRowWidth; j++)
        {
            var index = (ulong)(j + 1);
            var move = IsEqual(magnitude, index);
            CMov(ref result, entries[j], move);
        }

        var negated = Neg(result);
        CMov(ref result, negated, negative);
        return result;
    }

    /// <summary>
    /// Returns 1 when <paramref name="a"/> equals <paramref name="b"/> and 0 otherwise, for values below <c>2^63</c>,
    /// without a branch.
    /// </summary>
    /// <param name="a">The first value, below <c>2^63</c>.</param>
    /// <param name="b">The second value, below <c>2^63</c>.</param>
    /// <returns>1 when the values are equal, and 0 otherwise.</returns>
    [MethodImpl(Opt)]
    private static ulong IsEqual(ulong a, ulong b) => ((a ^ b) - 1) >> 63;

    // Mirrors Ge25519.ToWidth5Naf, which recodes a 32-byte scalar into 257 digits: a fix belongs in both.
    /// <summary>
    /// Recodes a 456-bit little-endian scalar into its width-5 non-adjacent form: 457 digits, each 0 or odd in
    /// <c>[-15, 15]</c>, with <c>scalar = sum of digit[i] * 2^i</c>. It operates on public values, so it may branch.
    /// </summary>
    /// <param name="scalar">The 57-byte little-endian scalar, a public value.</param>
    /// <param name="digits">The 457 digits, least significant first.</param>
    private static void ToWidth5Naf(ReadOnlySpan<byte> scalar, Span<sbyte> digits)
    {
        Span<ulong> k = stackalloc ulong[9];
        for (var limb = 0; limb < 7; limb++)
        {
            var limbBytes = scalar.Slice(limb * 8, 8);
            k[limb] = BinaryPrimitives.ReadUInt64LittleEndian(limbBytes);
        }

        k[7] = scalar[EncodedSize - 1];
        k[8] = 0;
        for (var i = 0; i < digits.Length; i++)
        {
            var digit = 0;
            if ((k[0] & 1) == 1)
            {
                // The digit is k mod 32 taken in [-16, 16); subtracting it clears k's low five bits.
                digit = (int)(k[0] & 31);
                if (digit >= 16)
                {
                    digit -= 32;
                    AddSmall(k, (ulong)-digit);
                }
                else
                {
                    k[0] -= (ulong)digit;
                }
            }

            digits[i] = (sbyte)digit;
            ShiftRightOne(k);
        }
    }

    /// <summary>
    /// Adds a value below <c>2^63</c> to a little-endian multi-limb number, carrying across limbs.
    /// </summary>
    /// <param name="k">The limbs of the number, least significant first, updated in place.</param>
    /// <param name="value">The value to add, below <c>2^63</c>.</param>
    private static void AddSmall(Span<ulong> k, ulong value)
    {
        var carry = value;
        for (var limb = 0; limb < k.Length && carry != 0; limb++)
        {
            var sum = k[limb] + carry;
            carry = sum < k[limb] ? 1UL : 0UL;
            k[limb] = sum;
        }
    }

    /// <summary>
    /// Shifts a little-endian multi-limb number right by one bit.
    /// </summary>
    /// <param name="k">The limbs of the number, least significant first, updated in place.</param>
    private static void ShiftRightOne(Span<ulong> k)
    {
        for (var limb = 0; limb < k.Length - 1; limb++)
        {
            k[limb] = (k[limb] >> 1) | (k[limb + 1] << 63);
        }

        k[^1] >>= 1;
    }

    /// <summary>
    /// Fills <paramref name="multiples"/> with the odd multiples <c>point, 3 * point, ...</c>, one for each of its
    /// elements.
    /// </summary>
    /// <param name="point">The point whose odd multiples to compute.</param>
    /// <param name="multiples">The multiples, smallest first; it holds at least one element.</param>
    private static void ComputeOddMultiples(in Ge448 point, Span<Ge448> multiples)
    {
        var twice = Dbl(point);
        var multiple = point;
        multiples[0] = multiple;
        for (var j = 1; j < multiples.Length; j++)
        {
            multiple = Add(multiple, twice);
            multiples[j] = multiple;
        }
    }

    // Mirrors Ge25519.AddNafDigit, which adds from cached multiples: a fix belongs in both.
    /// <summary>
    /// Adds <c>digit * P</c> for an odd digit in <c>[-15, 15]</c>, or nothing for 0, where
    /// <paramref name="multiples"/> holds <c>P, 3P, ..., 15P</c>. Kept out of line, so
    /// <see cref="DoubleScalarMultVartime"/> inlines no copy of <see cref="Add(in Ge448, in Ge448)"/>'s field
    /// multiplications for its two calls.
    /// </summary>
    /// <param name="r">The point to add to.</param>
    /// <param name="multiples">The odd multiples <c>P, 3P, ..., 15P</c>.</param>
    /// <param name="digit">The digit, 0 or odd in <c>[-15, 15]</c>, a public value.</param>
    /// <returns>The sum <c>r + digit * P</c>.</returns>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static Ge448 AddNafDigit(in Ge448 r, ReadOnlySpan<Ge448> multiples, sbyte digit)
    {
        if (digit == 0)
        {
            return r;
        }

        var entry = digit > 0 ? multiples[digit >> 1] : Neg(multiples[-digit >> 1]);
        return Add(r, entry);
    }

    /// <summary>Encodes the point as its 57-byte compressed form (56-byte y plus the sign bit of x in byte
    /// 56).</summary>
    public readonly void ToBytes(Span<byte> destination)
    {
        var zInv = Fe448.Invert(_z);
        var x = Fe448.Mul(_x, zInv);
        var y = Fe448.Mul(_y, zInv);
        destination[..EncodedSize].Clear();
        y.ToBytes(destination[..56]);
        destination[56] = (byte)(x.IsNegative() << 7);
    }

    /// <summary>Decodes a 57-byte compressed point, rejecting a non-canonical <c>y</c> or a missing square
    /// root.</summary>
    public static bool TryFromBytes(ReadOnlySpan<byte> source, out Ge448 point)
    {
        point = default;
        if (source.Length != EncodedSize || (source[56] & 0x7F) != 0)
        {
            return false; // the unused low bits of the final octet must be zero
        }

        var signBit = (ulong)(source[56] >> 7);
        var y = Fe448.FromBytes(source[..56]);

        Span<byte> reencoded = stackalloc byte[56];
        y.ToBytes(reencoded);
        if (!reencoded.SequenceEqual(source[..56]))
        {
            return false; // non-canonical y
        }

        if (!TryRecoverX(y, signBit, out var x))
        {
            return false;
        }

        point = new Ge448
        {
            _x = x,
            _y = y,
            _z = Fe448.One,
            _t = Fe448.Mul(x, y),
        };
        return true;
    }

    // Recovers x from y and the sign bit per RFC 8032 §5.2.3 (p ≡ 3 mod 4, so there is no sqrt(-1) correction).
    private static bool TryRecoverX(in Fe448 y, ulong signBit, out Fe448 x)
    {
        var y2 = Fe448.Sqr(y);
        var u = Fe448.Sub(y2, Fe448.One);
        var dy2 = Fe448.Mul(D, y2);
        var v = Fe448.Sub(dy2, Fe448.One);
        var vInverse = Fe448.Invert(v);
        var uvInverse = Fe448.Mul(u, vInverse);
        var candidate = Fe448.Sqrt(uvInverse);

        var candidateSquared = Fe448.Sqr(candidate);
        var vxx = Fe448.Mul(v, candidateSquared);
        if (Fe448.Sub(vxx, u).IsNonZero() != 0)
        {
            x = default;
            return false; // not a square: invalid point
        }

        if (candidate.IsNonZero() == 0 && signBit == 1)
        {
            x = default;
            return false;
        }

        if (candidate.IsNegative() != signBit)
        {
            candidate = Fe448.Neg(candidate);
        }

        x = candidate;
        return true;
    }
}
