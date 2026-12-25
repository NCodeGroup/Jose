// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Cose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose;

/// <summary>
/// The outcome of verifying one countersignature of a COSE message.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1655.
[PublicAPI]
public sealed class CoseCountersignatureResult
{
    /// <summary>
    /// Gets the layer the countersignature counters. The countersignatures of a full countersignature counter
    /// <c>Target.Countersignature(Index)</c>.
    /// </summary>
    public required CoseCountersignatureTarget Target { get; init; }

    /// <summary>
    /// Gets the position of the countersignature in its layer's countersignature parameter, which is zero for one alone
    /// and for an abbreviated one.
    /// </summary>
    public required int Index { get; init; }

    /// <summary>
    /// Gets a value indicating whether the countersignature is abbreviated.
    /// </summary>
    public required bool IsAbbreviated { get; init; }

    /// <summary>
    /// Gets the header buckets of a full countersignature, or <c>null</c> when it is abbreviated.
    /// </summary>
    public CoseLayerHeaders? Headers { get; init; }

    /// <summary>
    /// Gets the signature algorithm that verified the countersignature, or <c>null</c> when it failed.
    /// </summary>
    public CoseAlgorithm? Algorithm { get; init; }

    /// <summary>
    /// Gets the key that verified the countersignature, or <c>null</c> when it failed.
    /// </summary>
    public SecretKey? Key { get; init; }

    /// <summary>
    /// Gets the <see cref="CoseFailureCodes"/> code that says why the countersignature failed, or <c>null</c> when it
    /// verified.
    /// </summary>
    public string? FailureCode { get; init; }

    /// <summary>
    /// Gets the message that says why the countersignature failed, or <c>null</c> when it verified.
    /// </summary>
    public string? FailureReason { get; init; }

    /// <summary>
    /// Gets a value indicating whether the countersignature verified.
    /// </summary>
    public bool IsVerified => FailureCode is null;
}
