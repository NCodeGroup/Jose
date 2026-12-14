// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose.Algorithms;

namespace NCode.Cose.Messages;

/// <summary>
/// Holds one verification of the countersignatures of a message: the message, what the verifier accepts, the algorithm
/// it names for an abbreviated countersignature, and the results so far.
/// </summary>
// See ADR-1655 decision 6.
internal sealed class CoseCountersignatureVerification
{
    /// <summary>
    /// Gets the parsed message.
    /// </summary>
    public required ParsedCoseMessage Parsed { get; init; }

    /// <summary>
    /// Gets what the verifier accepts of the countersignatures.
    /// </summary>
    public required CoseCountersignatureParameters Parameters { get; init; }

    /// <summary>
    /// Gets the algorithm the verifier names for an abbreviated countersignature, or <c>null</c> when it names none.
    /// </summary>
    public CoseAlgorithmBinding? AbbreviatedBinding { get; init; }

    /// <summary>
    /// Gets the results so far, one per countersignature, in the order they are verified.
    /// </summary>
    public required List<CoseCountersignatureResult> Results { get; init; }
}
