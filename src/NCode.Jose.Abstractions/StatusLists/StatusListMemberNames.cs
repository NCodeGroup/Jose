// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Jose.StatusLists;

/// <summary>
/// Provides the member names of a status list and of a token's status reference (draft-ietf-oauth-status-list-21 §4.2,
/// §4.3, §6.2 and §6.3), which the JSON and the CBOR forms share.
/// </summary>
/// <seealso href="/guides/token-status-lists/"/>
[PublicAPI]
[Experimental("NCJEXP0002")]
public static class StatusListMemberNames
{
    /// <summary>
    /// The name of the member of a token's <c>status</c> claim that holds its status list reference
    /// (draft-ietf-oauth-status-list-21 §6.2 and §6.3), in the JSON and the CBOR forms alike. The claim of a JWT
    /// status list token that holds the list is <see cref="JoseClaimNames.Payload.StatusList"/>, whose value this one
    /// takes.
    /// </summary>
    public const string StatusList = JoseClaimNames.Payload.StatusList;

    /// <summary>
    /// The name of the member that holds the number of bits of each status.
    /// </summary>
    public const string Bits = "bits";

    /// <summary>
    /// The name of the member that holds the compressed status list.
    /// </summary>
    public const string Lst = "lst";

    /// <summary>
    /// The name of the member that holds the index of a token's status in its list.
    /// </summary>
    public const string Idx = "idx";

    /// <summary>
    /// The name of the member that holds the URI of a token's status list.
    /// </summary>
    public const string Uri = "uri";
}
