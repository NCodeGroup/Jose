// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;
using NCode.Jose.StatusLists;

namespace NCode.Jwt.Validation;

/// <summary>
/// A requirement that checks a token's status in a Token Status List (draft-ietf-oauth-status-list-21): it reads the
/// token's <c>status.status_list</c> reference, fetches the status list token from the <see cref="Resolver"/> the
/// caller supplies, reads it under <see cref="StatusListTokenParameters"/> (it counts only when it verifies and its
/// <c>sub</c> equals the reference's <c>uri</c>) and accepts the token only when its status is in
/// <see cref="AcceptedStatuses"/>, <see cref="TokenStatuses.Valid"/> alone by default. It is judged after every other
/// requirement but <see cref="TokenReplayRequirement"/> and does nothing once a requirement has failed, so a token
/// that fails its own rules fetches no list and a revoked token takes no replay entry. A token without
/// <c>status.status_list</c> fails it: a caller who adds the requirement requires a status. It reports
/// <see cref="JwtValidationFailureCodes.InvalidStatusReference"/>,
/// <see cref="JwtValidationFailureCodes.StatusListUnavailable"/>, <see cref="JwtValidationFailureCodes.StatusListRejected"/>,
/// <see cref="JwtValidationFailureCodes.StatusIndexOutOfRange"/>, <see cref="JwtValidationFailureCodes.TokenRevoked"/>,
/// <see cref="JwtValidationFailureCodes.TokenSuspended"/> and
/// <see cref="JwtValidationFailureCodes.TokenStatusRefused"/>.
/// </summary>
/// <seealso href="/guides/token-status-lists/"/>
// See ADR-1651 decision 4.
[PublicAPI]
[Experimental("NCJEXP0002")]
public sealed class TokenStatusRequirement : IJwtValidationRequirement
{
    /// <summary>
    /// Gets the statuses accepted by default: <see cref="TokenStatuses.Valid"/> alone.
    /// </summary>
    private static FrozenSet<byte> DefaultAcceptedStatuses { get; } =
        new[] { TokenStatuses.Valid }.ToFrozenSet();

    /// <summary>
    /// Initializes a new instance of the <see cref="TokenStatusRequirement"/> class.
    /// </summary>
    /// <param name="resolver">The resolver that fetches a status list token by its URI.</param>
    /// <param name="statusListTokenParameters">The validation parameters under which a status list token is read:
    /// its keys, signature algorithms and issuers, with the status list token profile applied
    /// (<c>ValidateStatusListToken</c>).</param>
    /// <exception cref="ArgumentNullException"><paramref name="resolver"/> or
    /// <paramref name="statusListTokenParameters"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="statusListTokenParameters"/> has no
    /// <see cref="StatusListTokenRequirement"/>, or holds a <see cref="TokenStatusRequirement"/> itself.</exception>
    public TokenStatusRequirement(
        IStatusListTokenResolver resolver,
        JwtValidationParameters statusListTokenParameters
    )
    {
        ArgumentNullException.ThrowIfNull(resolver);
        ArgumentNullException.ThrowIfNull(statusListTokenParameters);

        var hasProfile = false;
        var checksStatus = false;
        foreach (var requirement in statusListTokenParameters.Requirements)
        {
            hasProfile |= requirement is StatusListTokenRequirement;
            checksStatus |= requirement is TokenStatusRequirement;
        }

        if (!hasProfile)
        {
            throw new ArgumentException(
                "Apply ValidateStatusListToken to the parameters of the status list token.",
                nameof(statusListTokenParameters)
            );
        }

        if (checksStatus)
        {
            throw new ArgumentException(
                "The parameters of the status list token must not check a status themselves.",
                nameof(statusListTokenParameters)
            );
        }

        Resolver = resolver;
        StatusListTokenParameters = statusListTokenParameters;
    }

    /// <summary>
    /// Gets the resolver that fetches a status list token by its URI.
    /// </summary>
    public IStatusListTokenResolver Resolver { get; }

    /// <summary>
    /// Gets the validation parameters under which a status list token is read.
    /// </summary>
    public JwtValidationParameters StatusListTokenParameters { get; }

    /// <summary>
    /// Gets the statuses that the requirement accepts. The default is <see cref="TokenStatuses.Valid"/> alone. The
    /// value is copied when it is set.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The value is empty.</exception>
    public IReadOnlyCollection<byte> AcceptedStatuses
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);

            var statuses = value.ToFrozenSet();
            if (statuses.Count == 0)
            {
                throw new ArgumentException("At least one status must be accepted.", nameof(value));
            }

            field = statuses;
        }
    } = DefaultAcceptedStatuses;

    /// <summary>
    /// Gets the most bytes a status list may hold after decompression. The default is
    /// <see cref="TokenStatusList.DefaultMaxDecompressedSizeBytes"/>.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is less than 1.</exception>
    public int MaxDecompressedSizeBytes
    {
        get;
        init
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, 1);
            field = value;
        }
    } = TokenStatusList.DefaultMaxDecompressedSizeBytes;
}
