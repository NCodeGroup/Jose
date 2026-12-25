// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;
using NCode.Jose.StatusLists;

namespace NCode.Cwt.Validation;

/// <summary>
/// States how the CWT validator checks a token's status in a Token Status List (draft-ietf-oauth-status-list-21): it
/// reads the <c>status_list</c> reference of the token's <c>status</c> claim, gets the status list token from the
/// <see cref="Resolver"/> the caller supplies, reads it as a CWT under <see cref="StatusListTokenParameters"/>, so
/// that it counts only when it verifies and its <c>sub</c> equals the reference's <c>uri</c>, and accepts the token
/// only when its status is in <see cref="AcceptedStatuses"/>, <see cref="TokenStatuses.Valid"/> alone by default. The
/// check runs after every other rule of the validation, so a token that fails its own rules fetches no list, and a
/// token without a reference fails it.
/// </summary>
/// <seealso href="/guides/token-status-lists/"/>
// See ADR-1651 and ADR-1666.
[PublicAPI]
[Experimental("NCJEXP0002")]
public sealed class CwtTokenStatusCheck
{
    /// <summary>
    /// Gets the statuses accepted by default: <see cref="TokenStatuses.Valid"/> alone.
    /// </summary>
    private static FrozenSet<byte> DefaultAcceptedStatuses { get; } =
        new[] { TokenStatuses.Valid }.ToFrozenSet();

    /// <summary>
    /// Initializes a new instance of the <see cref="CwtTokenStatusCheck"/> class.
    /// </summary>
    /// <param name="resolver">The resolver that fetches a status list token by its URI.</param>
    /// <param name="statusListTokenParameters">The validation parameters under which a status list token is read: its
    /// algorithms, keys and issuers, with <see cref="CwtValidationParameters.TokenType"/> set to
    /// <c>application/statuslist+cwt</c>.</param>
    /// <exception cref="ArgumentNullException"><paramref name="resolver"/> or
    /// <paramref name="statusListTokenParameters"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The <see cref="CwtValidationParameters.TokenType"/> of
    /// <paramref name="statusListTokenParameters"/> is not <c>application/statuslist+cwt</c>, or its
    /// <see cref="CwtValidationParameters.TokenStatusCheck"/> is set.</exception>
    public CwtTokenStatusCheck(
        IStatusListTokenResolver resolver,
        CwtValidationParameters statusListTokenParameters
    )
    {
        ArgumentNullException.ThrowIfNull(resolver);
        ArgumentNullException.ThrowIfNull(statusListTokenParameters);

        if (
            !string.Equals(
                statusListTokenParameters.TokenType,
                StatusListToken.CwtMediaType,
                StringComparison.Ordinal
            )
        )
        {
            throw new ArgumentException(
                $"The TokenType of the parameters of a status list token must be '{StatusListToken.CwtMediaType}'.",
                nameof(statusListTokenParameters)
            );
        }

        if (statusListTokenParameters.TokenStatusCheck is not null)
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
    public CwtValidationParameters StatusListTokenParameters { get; }

    /// <summary>
    /// Gets the statuses that the check accepts. The default is <see cref="TokenStatuses.Valid"/> alone. The value is
    /// copied when it is set.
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
