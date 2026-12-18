// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Runtime.CompilerServices;

namespace NCode.Jose.EdDsa.Math;

/// <summary>
/// A point of the Ed25519 group in the cached form <c>(Y + X, Y - X, Z, 2*d*T)</c> of its extended coordinates, which
/// <see cref="Ge25519.Add(in Ge25519, in Ge25519Cached)"/> adds to a point without recomputing the sums or multiplying
/// by the curve constant. The fixed-base table and the tables of odd multiples hold points in this form. Negation and
/// the conditional move are branch-free, so a constant-time table lookup can select and negate an entry by a secret
/// digit.
/// </summary>
internal struct Ge25519Cached
{
    private const MethodImplOptions Opt =
        MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization;

    private Fe25519 _yPlusX;
    private Fe25519 _yMinusX;
    private Fe25519 _z;
    private Fe25519 _t2d;

    /// <summary>
    /// Gets the identity point <c>(0, 1)</c> in cached form: <c>(1, 1, 1, 0)</c>.
    /// </summary>
    public static Ge25519Cached Identity =>
        new()
        {
            _yPlusX = Fe25519.One,
            _yMinusX = Fe25519.One,
            _z = Fe25519.One,
            _t2d = Fe25519.Zero,
        };

    /// <summary>
    /// Gets the sum <c>Y + X</c> of the point's extended coordinates.
    /// </summary>
    public readonly Fe25519 YPlusX => _yPlusX;

    /// <summary>
    /// Gets the difference <c>Y - X</c> of the point's extended coordinates.
    /// </summary>
    public readonly Fe25519 YMinusX => _yMinusX;

    /// <summary>
    /// Gets the point's extended coordinate <c>Z</c>.
    /// </summary>
    public readonly Fe25519 Z => _z;

    /// <summary>
    /// Gets the point's extended coordinate <c>T</c> multiplied by <c>2*d</c>.
    /// </summary>
    public readonly Fe25519 T2d => _t2d;

    /// <summary>
    /// Creates a cached point from its four coordinates.
    /// </summary>
    /// <param name="yPlusX">The sum <c>Y + X</c>.</param>
    /// <param name="yMinusX">The difference <c>Y - X</c>.</param>
    /// <param name="z">The coordinate <c>Z</c>.</param>
    /// <param name="t2d">The coordinate <c>T</c> multiplied by <c>2*d</c>.</param>
    /// <returns>The cached point.</returns>
    [MethodImpl(Opt)]
    public static Ge25519Cached Create(
        in Fe25519 yPlusX,
        in Fe25519 yMinusX,
        in Fe25519 z,
        in Fe25519 t2d
    ) =>
        new()
        {
            _yPlusX = yPlusX,
            _yMinusX = yMinusX,
            _z = z,
            _t2d = t2d,
        };

    /// <summary>
    /// Negates a cached point, <c>(x, y)</c> to <c>(-x, y)</c>, by swapping <c>Y + X</c> with <c>Y - X</c> and negating
    /// <c>2*d*T</c>, without a branch.
    /// </summary>
    /// <param name="p">The point to negate.</param>
    /// <returns>The negated point.</returns>
    [MethodImpl(Opt)]
    public static Ge25519Cached Neg(in Ge25519Cached p) =>
        new()
        {
            _yPlusX = p._yMinusX,
            _yMinusX = p._yPlusX,
            _z = p._z,
            _t2d = Fe25519.Neg(p._t2d),
        };

    /// <summary>
    /// Constant-time conditional move: sets <paramref name="r"/> to <paramref name="a"/> when <paramref name="move"/>
    /// is 1, leaving it unchanged when 0.
    /// </summary>
    /// <param name="r">The point to overwrite.</param>
    /// <param name="a">The point to copy.</param>
    /// <param name="move">1 to copy <paramref name="a"/>, 0 to keep <paramref name="r"/>.</param>
    [MethodImpl(Opt)]
    public static void CMov(ref Ge25519Cached r, in Ge25519Cached a, ulong move)
    {
        Fe25519.CMov(ref r._yPlusX, a._yPlusX, move);
        Fe25519.CMov(ref r._yMinusX, a._yMinusX, move);
        Fe25519.CMov(ref r._z, a._z, move);
        Fe25519.CMov(ref r._t2d, a._t2d, move);
    }
}
