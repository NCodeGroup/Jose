// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Jose.DPoP.Http.Protocol;

// RFC 9449 §8, §8.1 and §8.2; see ADR-1633 decision 5 and ADR-1717.
/// <summary>
/// Provides the check of a nonce and the read of the nonce that a response carries.
/// </summary>
/// <seealso href="/guides/send-dpop-proofs/"/>
[PublicAPI]
public static class DPoPNonceHeader
{
    // NQCHAR (RFC 6749 Appendix A): %x21 / %x23-5B / %x5D-7E.
    /// <summary>
    /// Gets the characters that a nonce may hold.
    /// </summary>
    private static SearchValues<char> NonceCharacters { get; } =
        SearchValues.Create(
            "!#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{|}~"
        );

    /// <summary>
    /// Determines whether a value is a nonce: not empty and made only of the characters a nonce may hold.
    /// </summary>
    /// <param name="value">The value to check.</param>
    /// <returns><see langword="true"/> when <paramref name="value"/> is a nonce.</returns>
    public static bool IsNonce(ReadOnlySpan<char> value)
    {
        return !value.IsEmpty && !value.ContainsAnyExcept(NonceCharacters);
    }

    /// <summary>
    /// Reads the nonce of a response, which is ignored when the response has no <c>DPoP-Nonce</c> header, has more than
    /// one, or holds a value that is not a nonce.
    /// </summary>
    /// <param name="response">The response to read.</param>
    /// <param name="nonce">The nonce when the method returns <see langword="true"/>; otherwise <see langword="null"/>.</param>
    /// <returns><see langword="true"/> when the response carries exactly one nonce.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="response"/> is <see langword="null"/>.</exception>
    public static bool TryRead(HttpResponseMessage response, [NotNullWhen(true)] out string? nonce)
    {
        ArgumentNullException.ThrowIfNull(response);

        nonce = null;

        if (!response.Headers.TryGetValues(DPoPHttpNames.NonceHeader, out var values))
        {
            return false;
        }

        var count = 0;
        var value = string.Empty;
        foreach (var item in values)
        {
            count++;
            value = item;
        }

        if (count != 1 || !IsNonce(value))
        {
            return false;
        }

        nonce = value;
        return true;
    }
}
