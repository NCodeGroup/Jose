// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;

namespace NCode.Jose.DPoP.Http.Nonces;

// RFC 9449 §8.2 and §9; see ADR-1633 decision 5.
/// <summary>
/// Keeps the last nonce each server gave to each named client. It is a singleton, so the handlers the client factory
/// builds again share it.
/// </summary>
internal class DPoPNonceStore
{
    /// <summary>
    /// The number of nonces the store holds before a new key empties it.
    /// </summary>
    public const int Capacity = 1000;

    /// <summary>
    /// Gets the nonces by key.
    /// </summary>
    private ConcurrentDictionary<DPoPNonceKey, string> Nonces { get; } = new();

    /// <summary>
    /// Gets the number of nonces held.
    /// </summary>
    public int Count => Nonces.Count;

    /// <summary>
    /// Gets the nonce held for a key.
    /// </summary>
    /// <param name="key">The key of the client and the origin.</param>
    /// <returns>The nonce, or <see langword="null"/> when none is held.</returns>
    public string? GetNonce(DPoPNonceKey key) => Nonces.GetValueOrDefault(key);

    /// <summary>
    /// Keeps the nonce for a key in place of the one held. A new key that finds the store full empties it first.
    /// </summary>
    /// <param name="key">The key of the client and the origin.</param>
    /// <param name="nonce">The nonce the server gave.</param>
    public void SetNonce(DPoPNonceKey key, string nonce)
    {
        if (!Nonces.ContainsKey(key) && Nonces.Count >= Capacity)
        {
            Nonces.Clear();
        }

        Nonces[key] = nonce;
    }
}
