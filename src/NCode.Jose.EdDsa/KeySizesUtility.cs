// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Jose.EdDsa;

/// <summary>
/// Checks a key size against a list of <see cref="KeySizes"/>: a copy of NCode.Secrets' <c>KeySizesUtility</c>,
/// which the package <c>NCode.Secrets.Abstractions</c> doesn't hold.
/// </summary>
// See ADR-1610 decision 1.
// The other copies of this class are in the packages NCode.Jose.Abstractions and NCode.Jose.
// A change to one copy is made to all three.
internal static class KeySizesUtility
{
    /// <summary>
    /// Determines whether <paramref name="size"/> is within the range of any of <paramref name="legalSizes"/>.
    /// </summary>
    /// <param name="legalSizes">The legal key sizes.</param>
    /// <param name="size">The size to check.</param>
    /// <returns><c>true</c> when one of <paramref name="legalSizes"/> admits <paramref name="size"/>; otherwise,
    /// <c>false</c>.</returns>
    public static bool IsLegalSize(IEnumerable<KeySizes> legalSizes, int size)
    {
        foreach (var legalSize in legalSizes)
        {
            if (IsLegalSize(legalSize, size))
                return true;
        }

        return false;
    }

    /// <summary>
    /// Determines whether <paramref name="size"/> is within the range of <paramref name="legalSize"/>.
    /// </summary>
    /// <param name="legalSize">The legal key sizes.</param>
    /// <param name="size">The size to check.</param>
    /// <returns><c>true</c> when <paramref name="legalSize"/> admits <paramref name="size"/>; otherwise,
    /// <c>false</c>.</returns>
    public static bool IsLegalSize(KeySizes legalSize, int size)
    {
        if (legalSize.SkipSize == 0)
        {
            return size == legalSize.MinSize;
        }

        return size >= legalSize.MinSize
            && size <= legalSize.MaxSize
            && (size - legalSize.MinSize) % legalSize.SkipSize == 0;
    }
}
