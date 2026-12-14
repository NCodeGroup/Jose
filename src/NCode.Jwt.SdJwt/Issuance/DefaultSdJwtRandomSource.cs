// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using NCode.Buffers;
using NCode.Jwt.SdJwt.Options;

namespace NCode.Jwt.SdJwt.Issuance;

/// <summary>
/// Provides the default implementation of <see cref="ISdJwtRandomSource"/> over <see cref="RandomNumberGenerator"/>,
/// the platform's cryptographically secure random number generator.
/// </summary>
/// <param name="optionsAccessor">The accessor of the options that size a salt.</param>
internal sealed class DefaultSdJwtRandomSource(IOptions<SdJwtOptions> optionsAccessor)
    : ISdJwtRandomSource
{
    private int SaltSizeBytes { get; } = optionsAccessor.Value.SaltSizeBytes;

    /// <inheritdoc />
    // See ADR-1567 decision 9, which takes random bytes from BufferFactory.RentRandom. A salt is not sensitive: the
    // disclosure that holds it is part of the SD-JWT the issuer hands to the holder.
    public string NextSalt()
    {
        using var lease = BufferFactory.RentRandom(
            SaltSizeBytes,
            isSensitive: false,
            out Span<byte> salt
        );
        return BinaryTextEncoding.EncodeToString(salt, BinaryTextFormat.Base64UrlStrict);
    }

    /// <inheritdoc />
    public int NextIndex(int maxExclusive) => RandomNumberGenerator.GetInt32(maxExclusive);
}
