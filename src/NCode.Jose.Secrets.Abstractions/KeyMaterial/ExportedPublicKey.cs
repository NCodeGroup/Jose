// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;
using NCode.Jose.Secrets.KeyTypes;

namespace NCode.Jose.Secrets.KeyMaterial;

/// <summary>
/// Represents the exported <b>public</b> material of an asymmetric secret key, produced by a
/// <see cref="ISecretKeyTypeDescriptor"/> — its <c>SubjectPublicKeyInfo</c> DER and PEM. No private key material is
/// included.
/// </summary>
// See ADR-1560.
[PublicAPI]
[ExcludeFromCodeCoverage]
public sealed class ExportedPublicKey
{
    /// <summary>
    /// Gets the public key as <c>SubjectPublicKeyInfo</c> DER (RFC 5280 §4.1.2.7).
    /// </summary>
    public required ReadOnlyMemory<byte> SubjectPublicKeyInfo { get; init; }

    /// <summary>
    /// Gets the public key as a <c>SubjectPublicKeyInfo</c> PEM (<c>-----BEGIN PUBLIC KEY-----</c>).
    /// </summary>
    public required string Pem { get; init; }
}
