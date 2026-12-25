// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.DPoP;

/// <summary>
/// Provides the settings of the in-memory <see cref="IDPoPNonceService"/> that <c>AddJoseLibrary</c> registers.
/// </summary>
/// <seealso href="/guides/validate-dpop-proofs/"/>
// See ADR-1631 decision 4.
[PublicAPI]
public sealed class DPoPNonceOptions
{
    /// <summary>
    /// Gets or sets how long a nonce stays current before the next call replaces it, more than zero and at most one
    /// hour; a replaced nonce is still accepted until it is twice this old. The default value is 5 minutes.
    /// </summary>
    public TimeSpan RotationPeriod { get; set; } = TimeSpan.FromMinutes(5);
}
