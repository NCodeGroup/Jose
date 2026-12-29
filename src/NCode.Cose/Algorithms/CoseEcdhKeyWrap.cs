// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Cose.Algorithms;

/// <summary>
/// Names the AES key wrap with which an ECDH algorithm encrypts the content key under the key it derives (RFC 9053
/// §6.4.1): the derived key is a key-encryption key, and the content key is drawn on its own and wrapped with it.
/// </summary>
/// <param name="Identifier">The COSE identifier of the key wrap, which the <c>COSE_KDF_Context</c> gives as the
/// algorithm the derived key is for.</param>
/// <param name="Name">The name of the JOSE AES key wrap algorithm that wraps the content key.</param>
/// <param name="KeySizeBits">The size, in bits, of the key-encryption key that HKDF derives.</param>
// See ADR-1736.
internal sealed record CoseEcdhKeyWrap(int Identifier, string Name, int KeySizeBits);
