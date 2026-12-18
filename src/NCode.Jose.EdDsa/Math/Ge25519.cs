// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace NCode.Jose.EdDsa.Math;

// ADR-1390 decision 2, as ADR-1704 amends it, sets which of these operations run in constant time.
/// <summary>
/// Points on the Ed25519 twisted-Edwards curve <c>-x^2 + y^2 = 1 + d*x^2*y^2</c> in extended homogeneous coordinates
/// <c>(X : Y : Z : T)</c> with <c>x = X/Z</c>, <c>y = Y/Z</c>, <c>x*y = T/Z</c>. Point addition and doubling use
/// branch-free field operations. Multiplication by a secret scalar is constant-time: the base point's goes through a
/// precomputed table read with masked selects, and any other point's through a double-and-add-always ladder with masked
/// selects. The double-scalar multiplication that verification uses and point decoding operate only on public values
/// and may branch. Clean-room implementation of the group defined by RFC 8032 §5.1.
/// </summary>
internal struct Ge25519
{
    private const MethodImplOptions Opt =
        MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization;

    /// <summary>
    /// The number of digits of a 256-bit scalar's width-5 non-adjacent form, at most 257.
    /// </summary>
    private const int NafLength = 257;

    private Fe25519 _x;
    private Fe25519 _y;
    private Fe25519 _z;
    private Fe25519 _t;

    // Curve constant d = -121665 / 121666, and 2*d (used by the addition formula). Computed once at type load.
    private static Fe25519 D { get; } =
        Fe25519.Mul(
            Fe25519.Neg(Fe25519.FromUInt64(121665)),
            Fe25519.Invert(Fe25519.FromUInt64(121666))
        );

    private static Fe25519 D2 { get; } = Fe25519.Add(D, D);

    public static Ge25519 Identity =>
        new()
        {
            _x = Fe25519.Zero,
            _y = Fe25519.One,
            _z = Fe25519.One,
            _t = Fe25519.Zero,
        };

    /// <summary>The Ed25519 base point B (generator), with <c>y = 4/5</c> and the even <c>x</c>.</summary>
    public static Ge25519 Base { get; } = ComputeBase();

    /// <summary>
    /// Gets the fixed-base table: 32 rows of 8 cached points, where entry <c>8 * i + j</c> holds
    /// <c>(j + 1) * 256^i * B</c>. <see cref="ScalarMultBase"/> reads a whole row for each signed radix-16 digit, so
    /// its memory accesses don't depend on the digit.
    /// </summary>
    private static Ge25519Cached[] BaseTable { get; } = ComputeBaseTable();

    /// <summary>
    /// Gets the cached odd multiples <c>B, 3B, ..., 15B</c>, which <see cref="DoubleScalarMultVartime"/> adds for the
    /// digits of the base point's scalar.
    /// </summary>
    private static Ge25519Cached[] BaseOddMultiples { get; } = ComputeBaseOddMultiples();

    private static Ge25519 ComputeBase()
    {
        var four = Fe25519.FromUInt64(4);
        var five = Fe25519.FromUInt64(5);
        var fiveInverse = Fe25519.Invert(five);
        var y = Fe25519.Mul(four, fiveInverse);
        if (!TryRecoverX(y, 0, out var x))
        {
            throw new InvalidOperationException("Failed to derive the Ed25519 base point.");
        }

        return new Ge25519
        {
            _x = x,
            _y = y,
            _z = Fe25519.One,
            _t = Fe25519.Mul(x, y),
        };
    }

    /// <summary>
    /// Computes <see cref="BaseTable"/> from <see cref="Base"/>: each row's first eight multiples, then eight doublings
    /// to the next row's base.
    /// </summary>
    /// <returns>The 256 entries of the table, row by row.</returns>
    private static Ge25519Cached[] ComputeBaseTable()
    {
        var table = new Ge25519Cached[32 * 8];
        var rowBase = Base;
        for (var row = 0; row < 32; row++)
        {
            var multiple = rowBase;
            table[row * 8] = multiple.ToCached();
            for (var column = 1; column < 8; column++)
            {
                multiple = Add(multiple, rowBase);
                table[(row * 8) + column] = multiple.ToCached();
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
    /// <returns>The cached points <c>B, 3B, ..., 15B</c>.</returns>
    private static Ge25519Cached[] ComputeBaseOddMultiples()
    {
        var multiples = new Ge25519Cached[8];
        ComputeOddMultiples(Base, multiples);
        return multiples;
    }

    [MethodImpl(Opt)]
    public static Ge25519 Add(in Ge25519 p, in Ge25519 q)
    {
        var yDifference = Fe25519.Sub(p._y, p._x);
        var qYDifference = Fe25519.Sub(q._y, q._x);
        var a = Fe25519.Mul(yDifference, qYDifference);
        var ySum = Fe25519.Add(p._y, p._x);
        var qYSum = Fe25519.Add(q._y, q._x);
        var b = Fe25519.Mul(ySum, qYSum);
        var pT = Fe25519.Mul(p._t, D2);
        var c = Fe25519.Mul(pT, q._t);
        var zSum = Fe25519.Add(p._z, p._z);
        var d = Fe25519.Mul(zSum, q._z);
        var e = Fe25519.Sub(b, a);
        var f = Fe25519.Sub(d, c);
        var g = Fe25519.Add(d, c);
        var h = Fe25519.Add(b, a);
        return new Ge25519
        {
            _x = Fe25519.Mul(e, f),
            _y = Fe25519.Mul(g, h),
            _t = Fe25519.Mul(e, h),
            _z = Fe25519.Mul(f, g),
        };
    }

    /// <summary>
    /// Adds a point in cached form to a point with the unified formula of <see cref="Add(in Ge25519, in Ge25519)"/>,
    /// whose sums and curve constant the cached form already holds.
    /// </summary>
    /// <param name="p">The point to add to.</param>
    /// <param name="q">The point to add, in cached form.</param>
    /// <returns>The sum <c>p + q</c>.</returns>
    [MethodImpl(Opt)]
    public static Ge25519 Add(in Ge25519 p, in Ge25519Cached q)
    {
        var yDifference = Fe25519.Sub(p._y, p._x);
        var a = Fe25519.Mul(yDifference, q.YMinusX);
        var ySum = Fe25519.Add(p._y, p._x);
        var b = Fe25519.Mul(ySum, q.YPlusX);
        var c = Fe25519.Mul(p._t, q.T2d);
        var zSum = Fe25519.Add(p._z, p._z);
        var d = Fe25519.Mul(zSum, q.Z);
        var e = Fe25519.Sub(b, a);
        var f = Fe25519.Sub(d, c);
        var g = Fe25519.Add(d, c);
        var h = Fe25519.Add(b, a);
        return new Ge25519
        {
            _x = Fe25519.Mul(e, f),
            _y = Fe25519.Mul(g, h),
            _t = Fe25519.Mul(e, h),
            _z = Fe25519.Mul(f, g),
        };
    }

    /// <summary>
    /// Converts the point to the cached form <c>(Y + X, Y - X, Z, 2*d*T)</c> that
    /// <see cref="Add(in Ge25519, in Ge25519Cached)"/> adds.
    /// </summary>
    /// <returns>The same point in cached form.</returns>
    [MethodImpl(Opt)]
    public readonly Ge25519Cached ToCached()
    {
        var yPlusX = Fe25519.Add(_y, _x);
        var yMinusX = Fe25519.Sub(_y, _x);
        var t2d = Fe25519.Mul(_t, D2);
        return Ge25519Cached.Create(yPlusX, yMinusX, _z, t2d);
    }

    [MethodImpl(Opt)]
    public static Ge25519 Dbl(in Ge25519 p)
    {
        var a = Fe25519.Sqr(p._x);
        var b = Fe25519.Sqr(p._y);
        var zSquared = Fe25519.Sqr(p._z);
        var c = Fe25519.Add(zSquared, zSquared);
        var xySum = Fe25519.Add(p._x, p._y);
        var xySquared = Fe25519.Sqr(xySum);
        var xySquaredMinusA = Fe25519.Sub(xySquared, a);
        var e = Fe25519.Sub(xySquaredMinusA, b);
        var g = Fe25519.Sub(b, a);
        var f = Fe25519.Sub(g, c);
        var abSum = Fe25519.Add(a, b);
        var h = Fe25519.Neg(abSum);
        return new Ge25519
        {
            _x = Fe25519.Mul(e, f),
            _y = Fe25519.Mul(g, h),
            _t = Fe25519.Mul(e, h),
            _z = Fe25519.Mul(f, g),
        };
    }

    [MethodImpl(Opt)]
    public static Ge25519 Neg(in Ge25519 p) =>
        new()
        {
            _x = Fe25519.Neg(p._x),
            _y = p._y,
            _z = p._z,
            _t = Fe25519.Neg(p._t),
        };

    [MethodImpl(Opt)]
    public static void CMov(ref Ge25519 r, in Ge25519 a, ulong move)
    {
        Fe25519.CMov(ref r._x, a._x, move);
        Fe25519.CMov(ref r._y, a._y, move);
        Fe25519.CMov(ref r._z, a._z, move);
        Fe25519.CMov(ref r._t, a._t, move);
    }

    /// <summary>
    /// Computes <c>[scalar] * point</c> in constant time with a double-and-add-always ladder (the schedule is
    /// independent of the scalar). The tests compare <see cref="ScalarMultBase"/> and
    /// <see cref="DoubleScalarMultVartime"/> with it.
    /// </summary>
    /// <param name="scalar">The 32-byte little-endian scalar, which may be secret.</param>
    /// <param name="point">The point to multiply.</param>
    /// <returns>The product <c>[scalar] * point</c>.</returns>
    public static Ge25519 ScalarMult(ReadOnlySpan<byte> scalar, in Ge25519 point)
    {
        var r = Identity;
        for (var i = 255; i >= 0; i--)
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
    /// <c>B</c>: 64 additions of entries chosen by masked selects and four doublings.
    /// </summary>
    /// <param name="scalar">
    /// The 32-byte little-endian scalar, which may be secret. Its top bit must be clear, as it is for a clamped private
    /// scalar and for a scalar reduced modulo <c>L</c>.
    /// </param>
    /// <returns>The product <c>[scalar] * B</c>.</returns>
    public static Ge25519 ScalarMultBase(ReadOnlySpan<byte> scalar)
    {
        Debug.Assert(scalar[31] <= 127, "The scalar's top bit must be clear.");
        Span<sbyte> digits = stackalloc sbyte[64];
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
    /// into its width-5 non-adjacent form, so the sum takes at most 257 doublings and about 100 additions of
    /// precomputed odd multiples.
    /// </summary>
    /// <param name="a">The 32-byte little-endian scalar that multiplies <paramref name="point"/>.</param>
    /// <param name="point">The point to multiply, a public value.</param>
    /// <param name="b">The 32-byte little-endian scalar that multiplies the base point, a public value.</param>
    /// <returns>The sum <c>[a] * point + [b] * B</c>.</returns>
    public static Ge25519 DoubleScalarMultVartime(
        ReadOnlySpan<byte> a,
        in Ge25519 point,
        ReadOnlySpan<byte> b
    )
    {
        Span<sbyte> aDigits = stackalloc sbyte[NafLength];
        Span<sbyte> bDigits = stackalloc sbyte[NafLength];
        ToWidth5Naf(a, aDigits);
        ToWidth5Naf(b, bDigits);

        Span<Ge25519Cached> pointMultiples = stackalloc Ge25519Cached[8];
        ComputeOddMultiples(point, pointMultiples);
        ReadOnlySpan<Ge25519Cached> baseMultiples = BaseOddMultiples;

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
    /// Recodes a little-endian scalar whose top bit is clear into 64 signed radix-16 digits <c>e[i]</c> in
    /// <c>[-8, 8]</c>, with <c>scalar = sum of e[i] * 16^i</c>. The carry is computed with an arithmetic shift, so no
    /// branch depends on the scalar.
    /// </summary>
    /// <param name="scalar">The 32-byte little-endian scalar, whose top bit is clear.</param>
    /// <param name="digits">The 64 digits, least significant first.</param>
    private static void ToSignedRadix16(ReadOnlySpan<byte> scalar, Span<sbyte> digits)
    {
        for (var i = 0; i < 32; i++)
        {
            digits[2 * i] = (sbyte)(scalar[i] & 15);
            digits[(2 * i) + 1] = (sbyte)((scalar[i] >> 4) & 15);
        }

        var carry = 0;
        for (var i = 0; i < 63; i++)
        {
            var digit = digits[i] + carry;
            carry = (digit + 8) >> 4;
            digits[i] = (sbyte)(digit - (carry << 4));
        }

        digits[63] = (sbyte)(digits[63] + carry);
    }

    /// <summary>
    /// Adds <c>digits[i] * 256^(i / 2) * B</c> to <paramref name="r"/> for every second digit, starting at digit
    /// <paramref name="first"/>, in constant time. Kept out of line, so its caller inlines no copy of
    /// <see cref="Add(in Ge25519, in Ge25519Cached)"/>'s field multiplications.
    /// </summary>
    /// <param name="r">The point to add to.</param>
    /// <param name="digits">The 64 signed radix-16 digits of the scalar, each in <c>[-8, 8]</c>.</param>
    /// <param name="first">The first digit to add, 0 for the even digits or 1 for the odd ones.</param>
    /// <returns>The sum of <paramref name="r"/> and the chosen digits' terms.</returns>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static Ge25519 AddBaseDigits(in Ge25519 r, ReadOnlySpan<sbyte> digits, int first)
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
    /// <param name="row">The row of the fixed-base table, in <c>[0, 31]</c>.</param>
    /// <param name="digit">The signed digit, in <c>[-8, 8]</c>, which may be secret.</param>
    /// <returns>The point <c>digit * 256^row * B</c> in cached form.</returns>
    private static Ge25519Cached SelectBase(int row, sbyte digit)
    {
        var sign = digit >> 31;
        var magnitude = (ulong)((digit ^ sign) - sign);
        var negative = (ulong)(sign & 1);
        var entries = BaseTable.AsSpan(row * 8, 8);
        var result = Ge25519Cached.Identity;
        for (var j = 0; j < 8; j++)
        {
            var index = (ulong)(j + 1);
            var move = IsEqual(magnitude, index);
            Ge25519Cached.CMov(ref result, entries[j], move);
        }

        var negated = Ge25519Cached.Neg(result);
        Ge25519Cached.CMov(ref result, negated, negative);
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

    /// <summary>
    /// Recodes a 256-bit little-endian scalar into its width-5 non-adjacent form: 257 digits, each 0 or odd in
    /// <c>[-15, 15]</c>, with <c>scalar = sum of digit[i] * 2^i</c>. It operates on public values, so it may branch.
    /// </summary>
    /// <param name="scalar">The 32-byte little-endian scalar, a public value.</param>
    /// <param name="digits">The 257 digits, least significant first.</param>
    private static void ToWidth5Naf(ReadOnlySpan<byte> scalar, Span<sbyte> digits)
    {
        Span<ulong> k = stackalloc ulong[5];
        for (var limb = 0; limb < 4; limb++)
        {
            var limbBytes = scalar.Slice(limb * 8, 8);
            k[limb] = BinaryPrimitives.ReadUInt64LittleEndian(limbBytes);
        }

        k[4] = 0;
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
    /// Fills <paramref name="multiples"/> with the cached odd multiples <c>point, 3 * point, ...</c>, one for each of
    /// its elements.
    /// </summary>
    /// <param name="point">The point whose odd multiples to compute.</param>
    /// <param name="multiples">The multiples, smallest first; it holds at least one element.</param>
    private static void ComputeOddMultiples(in Ge25519 point, Span<Ge25519Cached> multiples)
    {
        var twice = Dbl(point);
        var twiceCached = twice.ToCached();
        var multiple = point;
        multiples[0] = multiple.ToCached();
        for (var j = 1; j < multiples.Length; j++)
        {
            multiple = Add(multiple, twiceCached);
            multiples[j] = multiple.ToCached();
        }
    }

    /// <summary>
    /// Adds <c>digit * P</c> for an odd digit in <c>[-15, 15]</c>, or nothing for 0, where
    /// <paramref name="multiples"/> holds <c>P, 3P, ..., 15P</c>. Kept out of line, so
    /// <see cref="DoubleScalarMultVartime"/> inlines no copy of <see cref="Add(in Ge25519, in Ge25519Cached)"/>'s field
    /// multiplications for its two calls.
    /// </summary>
    /// <param name="r">The point to add to.</param>
    /// <param name="multiples">The cached odd multiples <c>P, 3P, ..., 15P</c>.</param>
    /// <param name="digit">The digit, 0 or odd in <c>[-15, 15]</c>, a public value.</param>
    /// <returns>The sum <c>r + digit * P</c>.</returns>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static Ge25519 AddNafDigit(
        in Ge25519 r,
        ReadOnlySpan<Ge25519Cached> multiples,
        sbyte digit
    )
    {
        if (digit == 0)
        {
            return r;
        }

        var entry = digit > 0 ? multiples[digit >> 1] : Ge25519Cached.Neg(multiples[-digit >> 1]);
        return Add(r, entry);
    }

    /// <summary>Encodes the point as its 32-byte little-endian compressed form (y with the sign bit of x).</summary>
    public readonly void ToBytes(Span<byte> destination)
    {
        var zInv = Fe25519.Invert(_z);
        var x = Fe25519.Mul(_x, zInv);
        var y = Fe25519.Mul(_y, zInv);
        y.ToBytes(destination);
        destination[31] |= (byte)(x.IsNegative() << 7);
    }

    /// <summary>Decodes a 32-byte compressed point, rejecting a non-canonical <c>y</c> or a missing square
    /// root.</summary>
    public static bool TryFromBytes(ReadOnlySpan<byte> source, out Ge25519 point)
    {
        point = default;
        var signBit = (ulong)(source[31] >> 7);
        var y = Fe25519.FromBytes(source);

        // Reject a non-canonical y encoding (y must be the reduced representative in [0, p)).
        Span<byte> reencoded = stackalloc byte[32];
        y.ToBytes(reencoded);
        Span<byte> clean = stackalloc byte[32];
        source[..32].CopyTo(clean);
        clean[31] &= 0x7F;
        if (!reencoded.SequenceEqual(clean))
        {
            return false;
        }

        if (!TryRecoverX(y, signBit, out var x))
        {
            return false;
        }

        point = new Ge25519
        {
            _x = x,
            _y = y,
            _z = Fe25519.One,
            _t = Fe25519.Mul(x, y),
        };
        return true;
    }

    // Recovers x from y and the desired sign bit per RFC 8032 §5.1.3. Operates on public values, so it may branch.
    private static bool TryRecoverX(in Fe25519 y, ulong signBit, out Fe25519 x)
    {
        var y2 = Fe25519.Sqr(y);
        var u = Fe25519.Sub(y2, Fe25519.One);
        var dY2 = Fe25519.Mul(D, y2);
        var v = Fe25519.Add(dY2, Fe25519.One);

        var v2 = Fe25519.Sqr(v);
        var v3 = Fe25519.Mul(v2, v);
        var v3Squared = Fe25519.Sqr(v3);
        var v7 = Fe25519.Mul(v3Squared, v);
        var uv7 = Fe25519.Mul(u, v7);
        var pow = Fe25519.PowPMinus5Div8(uv7);
        var uv3 = Fe25519.Mul(u, v3);
        var candidate = Fe25519.Mul(uv3, pow);

        var candidateSquared = Fe25519.Sqr(candidate);
        var vxx = Fe25519.Mul(v, candidateSquared);
        if (Fe25519.Sub(vxx, u).IsNonZero() == 0)
        {
            // vxx == u: candidate is already a root.
        }
        else if (Fe25519.Add(vxx, u).IsNonZero() == 0)
        {
            // vxx == -u: multiply by sqrt(-1).
            candidate = Fe25519.Mul(candidate, Fe25519.SqrtMinusOne);
        }
        else
        {
            x = default;
            return false;
        }

        // x == 0 is only valid when the requested sign is positive (bit 0).
        if (candidate.IsNonZero() == 0 && signBit == 1)
        {
            x = default;
            return false;
        }

        if (candidate.IsNegative() != signBit)
        {
            candidate = Fe25519.Neg(candidate);
        }

        x = candidate;
        return true;
    }
}
