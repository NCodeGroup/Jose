// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Jose.StatusLists;

/// <summary>
/// Provides the failure codes of a status list that cannot be read.
/// </summary>
/// <seealso href="/guides/token-status-lists/"/>
// See ADR-1650.
[PublicAPI]
[Experimental("NCJEXP0002")]
public static class StatusListFailureCodes
{
    /// <summary>
    /// The status list, or the token that holds it, is malformed.
    /// </summary>
    public const string InvalidStatusList = "invalid_status_list";

    /// <summary>
    /// The status list decompresses to more bytes than the limit allows.
    /// </summary>
    public const string StatusListTooLarge = "status_list_too_large";

    /// <summary>
    /// The index of a token's status is past the end of its status list.
    /// </summary>
    public const string StatusIndexOutOfRange = "status_index_out_of_range";
}
