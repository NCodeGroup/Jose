// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Jose.StatusLists;

/// <summary>
/// Provides the status values that draft-ietf-oauth-status-list-21 §7.1 registers. Any other value reaches the caller
/// as it is.
/// </summary>
/// <seealso href="/guides/token-status-lists/"/>
// See ADR-1650 decision 5.
[PublicAPI]
[Experimental("NCJEXP0002")]
public static class TokenStatuses
{
    /// <summary>
    /// The token is valid (draft 21 §7.1's <c>VALID</c>).
    /// </summary>
    public const byte Valid = 0x00;

    /// <summary>
    /// The token is invalid, as a revoked one is (draft 21 §7.1's <c>INVALID</c>).
    /// </summary>
    public const byte Invalid = 0x01;

    /// <summary>
    /// The token is suspended, and may become valid again (draft 21 §7.1's <c>SUSPENDED</c>).
    /// </summary>
    public const byte Suspended = 0x02;
}
