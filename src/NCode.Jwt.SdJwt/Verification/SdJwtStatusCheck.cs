// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;
using NCode.Jose.StatusLists;

namespace NCode.Jwt.SdJwt.Verification;

/// <summary>
/// States how the SD-JWT verifier checks a credential's status in a Token Status List
/// (draft-ietf-oauth-status-list-21): once every other rule of the verification passes, it reads the
/// <c>status.status_list</c> reference of the issuer-signed payload, asks the <see cref="Resolver"/> for the status at
/// it, and accepts the credential only when the status is in <see cref="AcceptedStatuses"/>,
/// <see cref="TokenStatuses.Valid"/> alone by default. A credential without a reference fails the check, and one whose
/// status the resolver could not get fails it unless <see cref="AcceptUnavailableStatus"/> is set.
/// </summary>
/// <seealso href="/guides/sd-jwt/"/>
// See ADR-1732.
[PublicAPI]
[Experimental("NCJEXP0002")]
public sealed class SdJwtStatusCheck
{
    /// <summary>
    /// Gets the statuses accepted by default: <see cref="TokenStatuses.Valid"/> alone.
    /// </summary>
    private static FrozenSet<byte> DefaultAcceptedStatuses { get; } =
        new[] { TokenStatuses.Valid }.ToFrozenSet();

    /// <summary>
    /// Initializes a new instance of the <see cref="SdJwtStatusCheck"/> class.
    /// </summary>
    /// <param name="resolver">The resolver that gets a credential's status from its reference.</param>
    /// <exception cref="ArgumentNullException"><paramref name="resolver"/> is <see langword="null"/>.</exception>
    public SdJwtStatusCheck(ISdJwtStatusResolver resolver)
    {
        ArgumentNullException.ThrowIfNull(resolver);

        Resolver = resolver;
    }

    /// <summary>
    /// Gets the resolver that gets a credential's status from its reference.
    /// </summary>
    public ISdJwtStatusResolver Resolver { get; }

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
    /// Gets a value indicating whether a credential whose status the resolver could not get, because it threw an
    /// exception other than a <see cref="StatusListException"/>, passes the check. The default is
    /// <see langword="false"/>: such a credential fails with <c>status_list_unavailable</c>. A list the resolver read
    /// and refused, and a status the check doesn't accept, fail the credential either way.
    /// </summary>
    public bool AcceptUnavailableStatus { get; init; }
}
