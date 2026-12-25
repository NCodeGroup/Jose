// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Globalization;
using System.Text;
using JetBrains.Annotations;

namespace NCode.Cose;

/// <summary>
/// Names the layer a countersignature counters (RFC 9338 §3.3): the message body, a signature of a <c>COSE_Sign</c>
/// message, or a full countersignature of either, at any depth.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1655.
[PublicAPI]
public sealed class CoseCountersignatureTarget : IEquatable<CoseCountersignatureTarget>
{
    /// <summary>
    /// Gets the target that names the message body.
    /// </summary>
    public static CoseCountersignatureTarget Message { get; } = new(null, []);

    /// <summary>
    /// Creates a target that names a signature of a <c>COSE_Sign</c> message.
    /// </summary>
    /// <param name="index">The zero-based position of the signature.</param>
    /// <returns>The target.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="index"/> is negative.</exception>
    public static CoseCountersignatureTarget Signature(int index)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(index);

        return new CoseCountersignatureTarget(index, []);
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="CoseCountersignatureTarget"/> class.
    /// </summary>
    /// <param name="signatureIndex">The position of the signature, or <c>null</c> for the message body.</param>
    /// <param name="countersignatureIndexes">The position of each full countersignature on the way down.</param>
    private CoseCountersignatureTarget(
        int? signatureIndex,
        ImmutableArray<int> countersignatureIndexes
    )
    {
        SignatureIndex = signatureIndex;
        CountersignatureIndexes = countersignatureIndexes;
    }

    /// <summary>
    /// Gets the position of the signature of a <c>COSE_Sign</c> message, or <c>null</c> for the message body.
    /// </summary>
    public int? SignatureIndex { get; }

    /// <summary>
    /// Gets the position of each full countersignature on the way down from the body or the signature, which is empty
    /// for the layer itself.
    /// </summary>
    public ImmutableArray<int> CountersignatureIndexes { get; }

    /// <summary>
    /// Creates a target that names a full countersignature of this layer.
    /// </summary>
    /// <param name="index">The zero-based position of the countersignature in this layer.</param>
    /// <returns>The target.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="index"/> is negative.</exception>
    public CoseCountersignatureTarget Countersignature(int index)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(index);

        var indexes = CountersignatureIndexes.Add(index);
        return new CoseCountersignatureTarget(SignatureIndex, indexes);
    }

    /// <inheritdoc />
    public bool Equals(CoseCountersignatureTarget? other)
    {
        if (other is null)
        {
            return false;
        }

        return SignatureIndex == other.SignatureIndex
            && CountersignatureIndexes.SequenceEqual(other.CountersignatureIndexes);
    }

    /// <inheritdoc />
    public override bool Equals(object? obj) => Equals(obj as CoseCountersignatureTarget);

    /// <inheritdoc />
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(SignatureIndex);
        foreach (var index in CountersignatureIndexes)
        {
            hash.Add(index);
        }

        return hash.ToHashCode();
    }

    /// <summary>
    /// Returns the path of the target, such as <c>signature[1]/countersignature[0]</c>, or <c>message</c> for the body.
    /// </summary>
    public override string ToString()
    {
        var builder = new StringBuilder();
        if (SignatureIndex is { } signatureIndex)
        {
            builder.Append(CultureInfo.InvariantCulture, $"signature[{signatureIndex}]");
        }
        else
        {
            builder.Append("message");
        }

        foreach (var index in CountersignatureIndexes)
        {
            builder.Append(CultureInfo.InvariantCulture, $"/countersignature[{index}]");
        }

        return builder.ToString();
    }
}
