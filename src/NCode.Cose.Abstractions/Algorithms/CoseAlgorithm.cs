// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Cose.Algorithms;

/// <summary>
/// Describes one COSE algorithm: its IANA identifier and name, its class and the JOSE algorithm that implements it.
/// Descriptors are registered data, so an application adds an algorithm by registering a descriptor and never by
/// editing the library.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1409.
[PublicAPI]
public sealed class CoseAlgorithm
{
    /// <summary>
    /// Gets the value of the algorithm in the IANA COSE Algorithms registry.
    /// </summary>
    public required int Identifier { get; init; }

    /// <summary>
    /// Gets the name of the algorithm in the IANA COSE Algorithms registry.
    /// </summary>
    public required string Name { get; init; }

    /// <summary>
    /// Gets the class of the algorithm.
    /// </summary>
    public required CoseAlgorithmKind Kind { get; init; }

    /// <summary>
    /// Gets the name of the algorithm that implements this algorithm: a JOSE algorithm, so that no cryptography is
    /// duplicated, or, for AES-CCM and ChaCha20/Poly1305, which JOSE doesn't have, one the COSE package holds for COSE
    /// alone.
    /// </summary>
    // See ADR-1734.
    public required string JoseAlgorithmName { get; init; }

    /// <summary>
    /// Gets the size, in bytes, that a message authentication code is truncated to, or <c>null</c> when the tag is the
    /// full output. Only a <see cref="CoseAlgorithmKind.Mac"/> algorithm has a tag size.
    /// </summary>
    public int? TagSizeBytes { get; init; }
}
