// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Secrets.Keys;

namespace NCode.Cose.Keys;

/// <summary>
/// Represents a symmetric COSE_Key (RFC 9053 §6.1) that <see cref="ICoseKeyConverter.ReadSymmetricKey"/> read: the
/// secret key its <c>k</c> parameter holds and the Base IV (RFC 9052 §3.1) its <c>Base IV</c> parameter holds.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1740.
[PublicAPI]
public sealed class CoseSymmetricKey
{
    /// <summary>
    /// Gets the secret key the COSE_Key holds, with its <c>kid</c>, <c>alg</c> and <c>key_ops</c> as its metadata.
    /// </summary>
    public required SymmetricSecretKey SecretKey { get; init; }

    /// <summary>
    /// Gets the Base IV the COSE_Key carries, or <c>null</c> when it carries none. A message with a <c>Partial IV</c>
    /// makes its nonce with it, given as <see cref="CoseDecryptionParameters.BaseIv"/> to decrypt and as
    /// <see cref="CoseEncodingParameters.BaseIv"/> to encrypt.
    /// </summary>
    public ReadOnlyMemory<byte>? BaseIv { get; init; }
}
