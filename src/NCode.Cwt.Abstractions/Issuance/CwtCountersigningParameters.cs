// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Cose;

namespace NCode.Cwt.Issuance;

/// <summary>
/// Describes a countersignature of a CBOR Web Token (CWT): its countersigner, and what it covers besides the token.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1670.
[PublicAPI]
public sealed class CwtCountersigningParameters
{
    /// <summary>
    /// Gets the countersigner's credentials and header parameters.
    /// </summary>
    public required CoseSigner Countersigner { get; init; }

    /// <summary>
    /// Gets the external additional authenticated data of the countersignature.
    /// </summary>
    public ReadOnlyMemory<byte> ExternalAad { get; init; }

    /// <summary>
    /// Gets the type of the token's message when it carries no tag, or <c>null</c> to refuse an untagged message.
    /// </summary>
    public CoseMessageType? UntaggedMessageType { get; init; }
}
