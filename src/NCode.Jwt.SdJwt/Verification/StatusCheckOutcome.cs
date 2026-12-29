// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;

namespace NCode.Jwt.SdJwt.Verification;

/// <summary>
/// The outcome of checking a credential's status: accepted with its status read, accepted while its status was
/// unavailable, or the failure the verifier returns.
/// </summary>
// See ADR-1738.
internal readonly struct StatusCheckOutcome
{
    /// <summary>
    /// Initializes a new instance of the <see cref="StatusCheckOutcome"/> struct, with the flag and the failure
    /// the factories give it; a failure never has the flag set.
    /// </summary>
    /// <param name="isStatusUnavailable">Whether the resolver could not get the status.</param>
    /// <param name="failure">The failure the verifier returns, or <c>null</c> when the check accepted the status.</param>
    private StatusCheckOutcome(bool isStatusUnavailable, SdJwtVerificationResult? failure)
    {
        IsStatusUnavailable = isStatusUnavailable;
        Failure = failure;
    }

    /// <summary>
    /// Gets the outcome of a status the resolver read and the check accepts.
    /// </summary>
    public static StatusCheckOutcome Accepted => new(isStatusUnavailable: false, failure: null);

    /// <summary>
    /// Gets the outcome of a status the resolver could not get, which the check accepts because its
    /// <see cref="SdJwtStatusCheck.AcceptUnavailableStatus"/> is set.
    /// </summary>
    public static StatusCheckOutcome Unavailable => new(isStatusUnavailable: true, failure: null);

    /// <summary>
    /// Creates the outcome of a status the check refuses.
    /// </summary>
    /// <param name="failureCode">The code of the rule the credential's status failed.</param>
    /// <param name="failureReason">Why the credential's status is refused.</param>
    /// <returns>The outcome.</returns>
    public static StatusCheckOutcome Fail(string failureCode, string failureReason)
    {
        var failure = SdJwtVerificationResult.Fail(failureCode, failureReason);
        return new StatusCheckOutcome(isStatusUnavailable: false, failure);
    }

    /// <summary>
    /// Gets a value indicating whether the check accepted the credential's status.
    /// </summary>
    [MemberNotNullWhen(false, nameof(Failure))]
    public bool IsValid => Failure is null;

    /// <summary>
    /// Gets a value indicating whether the check accepted the credential while the resolver could not get its status.
    /// </summary>
    public bool IsStatusUnavailable { get; }

    /// <summary>
    /// Gets the failure the verifier returns, or <c>null</c> when the check accepted the credential's status.
    /// </summary>
    public SdJwtVerificationResult? Failure { get; }
}
