// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography.X509Certificates;
using JetBrains.Annotations;
using NCode.Secrets.Keys;

namespace NCode.Cose;

/// <summary>
/// Describes what a verifier accepts of the countersignatures of a COSE message. Nothing is inferred from the message.
/// </summary>
// See ADR-1655.
[PublicAPI]
public sealed class CoseCountersignatureParameters
{
    /// <summary>
    /// Gets the identifiers of the signature algorithms the verifier permits for a countersignature. The list must not
    /// be empty.
    /// </summary>
    public required IReadOnlyCollection<int> ValidAlgorithms { get; init; }

    /// <summary>
    /// Gets the keys of the countersigners that the verifier trusts.
    /// </summary>
    public required IReadOnlyCollection<SecretKey> Keys { get; init; }

    /// <summary>
    /// Gets the identifier of the signature algorithm of an abbreviated countersignature, which its context supplies; a
    /// <c>null</c> value fails each abbreviated countersignature with <c>algorithm_not_permitted</c>.
    /// </summary>
    public int? AbbreviatedAlgorithm { get; init; }

    /// <inheritdoc cref="CoseVerificationParameters.ExternalAad"/>
    public ReadOnlyMemory<byte> ExternalAad { get; init; }

    /// <inheritdoc cref="CoseVerificationParameters.DetachedContent"/>
    public ReadOnlyMemory<byte>? DetachedContent { get; init; }

    /// <inheritdoc cref="CoseVerificationParameters.UnderstoodCriticalHeaders"/>
    public IReadOnlyCollection<CoseLabel> UnderstoodCriticalHeaders { get; init; } = [];

    /// <inheritdoc cref="CoseVerificationParameters.UntaggedMessageType"/>
    public CoseMessageType? UntaggedMessageType { get; init; }

    /// <inheritdoc cref="CoseVerificationParameters.ClockSkew"/>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromMinutes(5);

    /// <inheritdoc cref="CoseVerificationParameters.CertificateChainPolicy"/>
    public X509ChainPolicy? CertificateChainPolicy { get; init; }
}
