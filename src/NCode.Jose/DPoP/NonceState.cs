// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.DPoP;

/// <summary>
/// Holds one partition's current and replaced nonces and the gate that guards them.
/// </summary>
internal sealed class NonceState
{
    /// <summary>
    /// Gets the gate that serializes reads and rotations of the partition's nonces.
    /// </summary>
    public Lock Gate { get; } = new();

    /// <summary>
    /// Gets or sets the current nonce, or <see langword="null"/> before the first is created.
    /// </summary>
    public string? CurrentNonce { get; set; }

    /// <summary>
    /// Gets or sets when the current nonce was created.
    /// </summary>
    public DateTimeOffset CurrentCreatedAt { get; set; }

    /// <summary>
    /// Gets or sets the replaced nonce, or <see langword="null"/> before the first rotation.
    /// </summary>
    public string? PreviousNonce { get; set; }

    /// <summary>
    /// Gets or sets when the replaced nonce was created.
    /// </summary>
    public DateTimeOffset PreviousCreatedAt { get; set; }
}
