// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Security.Cryptography.X509Certificates;
using JetBrains.Annotations;
using NCode.Cose;
using NCode.Secrets.Keys;

namespace NCode.Cwt.Validation;

/// <summary>
/// States the countersignatures (RFC 9338) a CBOR Web Token (CWT) must carry: a token passes only when a
/// countersignature of the body of its authenticated message, carried in the token or held apart from it, verifies with
/// one of the countersigners' keys. Nothing is inferred from the token. Each collection is copied when it is set and
/// refuses <see langword="null"/>.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1670 decision 5 and ADR-1680 decision 6.
[PublicAPI]
public sealed class CwtCountersignaturePolicy
{
    /// <summary>
    /// Gets the identifiers of the signature algorithms the validator permits for a countersignature. The list must
    /// not be empty.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public required IReadOnlyCollection<int> ValidAlgorithms
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    }

    /// <summary>
    /// Gets the keys of the countersigners that the validator trusts.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public required IReadOnlyCollection<SecretKey> Keys
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    }

    /// <summary>
    /// Gets the standalone countersignatures of the token that the caller holds apart from it, each a
    /// <c>COSE_Countersignature</c> under CBOR tag 19.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public IReadOnlyList<ReadOnlyMemory<byte>> StandaloneCountersignatures
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    } = [];

    /// <inheritdoc cref="CoseCountersignatureParameters.AbbreviatedAlgorithm"/>
    public int? AbbreviatedAlgorithm { get; init; }

    /// <summary>
    /// Gets the external additional authenticated data of the countersignatures.
    /// </summary>
    public ReadOnlyMemory<byte> ExternalAad { get; init; }

    /// <inheritdoc cref="CoseVerificationParameters.CertificateChainPolicy"/>
    public X509ChainPolicy? CertificateChainPolicy { get; init; }
}
