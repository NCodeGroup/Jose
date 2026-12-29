// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Cose.Algorithms;

/// <summary>
/// Names an ECDH algorithm whose key HKDF derives, the content key itself (RFC 9053 §6.3.1) or a key that wraps it
/// (§6.4.1), which the COSE package implements itself because no JOSE algorithm does: the catalog binds the COSE
/// descriptor whose JOSE algorithm name is <paramref name="Name"/> to a <see cref="CoseEcdhAlgorithm"/> over the
/// registered ECDH key agreements.
/// </summary>
/// <param name="Name">The name the descriptor gives as its JOSE algorithm name.</param>
/// <param name="HashAlgorithmName">The hash algorithm of HKDF.</param>
/// <param name="KeyWrap">The AES key wrap that encrypts the content key under the derived key, or <c>null</c> when the
/// derived key is the content key.</param>
/// <param name="IsStatic">Whether the sender agrees with a static key of its own (ECDH-SS) instead of an ephemeral one
/// (ECDH-ES).</param>
// See ADR-1735, ADR-1736 and ADR-1742.
internal sealed record CoseEcdhHkdf(
    string Name,
    HashAlgorithmName HashAlgorithmName,
    CoseEcdhKeyWrap? KeyWrap = null,
    bool IsStatic = false
);
