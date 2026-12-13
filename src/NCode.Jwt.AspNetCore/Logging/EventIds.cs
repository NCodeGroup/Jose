// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jwt.AspNetCore.Logging;

/// <summary>
/// Holds the event IDs of the package's log messages, which are append-only.
/// </summary>
internal static class EventIds
{
    /// <summary>
    /// The first event ID of the package's band, which starts at 2000.
    /// </summary>
    private const int Base = 2000;

    /// <summary>
    /// The event ID of a bearer token that the validator refused.
    /// </summary>
    public const int BearerTokenRefused = Base + 1;

    /// <summary>
    /// The event ID of an <c>Authorization</c> header that is not a well-formed bearer credential.
    /// </summary>
    public const int AuthorizationHeaderMalformed = Base + 2;

    /// <summary>
    /// The event ID of a DPoP-bound token that was presented as a bearer token.
    /// </summary>
    public const int BoundTokenPresentedAsBearer = Base + 3;

    /// <summary>
    /// The event ID of a DPoP-bound access token that the validator refused.
    /// </summary>
    public const int DPoPTokenRefused = Base + 4;

    /// <summary>
    /// The event ID of a DPoP proof that the validator refused.
    /// </summary>
    public const int DPoPProofRefused = Base + 5;
}
