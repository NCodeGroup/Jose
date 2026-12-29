// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Cose.Algorithms;

/// <summary>
/// Names an ECDH algorithm whose content key HKDF derives (RFC 9053 §6.3.1), which the COSE package implements itself
/// because no JOSE algorithm does: the catalog binds the COSE descriptor whose JOSE algorithm name is
/// <paramref name="Name"/> to a <see cref="CoseEcdhAlgorithm"/> over the registered ECDH key agreements.
/// </summary>
/// <param name="Name">The name the descriptor gives as its JOSE algorithm name.</param>
/// <param name="HashAlgorithmName">The hash algorithm of HKDF.</param>
// See ADR-1735.
internal sealed record CoseEcdhHkdf(string Name, HashAlgorithmName HashAlgorithmName);
