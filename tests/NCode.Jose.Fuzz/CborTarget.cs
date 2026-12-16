// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Provides the <c>cbor</c> target: a CBOR map with integer and text labels, such as a CWT claims set, decoded under the
/// library's limits.
/// </summary>
// See ADR-1692 decision 3: a map that fails throws a CoseException.
internal static class CborTarget
{
    /// <summary>
    /// The name of the target, which keys it in <see cref="FuzzTargets"/> and scopes the known findings it lets pass.
    /// </summary>
    public const string Name = "cbor";

    /// <summary>
    /// Decodes the input as a CBOR map.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Run(ReadOnlySpan<byte> input)
    {
        ReadOnlyMemory<byte> map = input.ToArray();
        var serializer = FuzzServices.Get<ICoseSerializer>();
        FuzzServices.Attempt(
            Name,
            () => serializer.DecodeMap(map),
            static exception => exception is CoseException
        );
    }

    /// <summary>
    /// Writes the seed: the claims set of RFC 8392 Appendix A.1.
    /// </summary>
    /// <param name="seeds">The writer of the target's seed corpus.</param>
    /// <param name="cancellationToken">A token that cancels the writing.</param>
    /// <returns>A task that completes when the seed is written.</returns>
    public static async ValueTask WriteSeedsAsync(
        SeedWriter seeds,
        CancellationToken cancellationToken
    )
    {
        var vectors = await TestVectors.ReadAsync("CoseVectors.cs", cancellationToken);
        seeds.Write("ClaimsA1", TestVectors.DecodeHex(vectors["ClaimsA1"]));
    }
}
