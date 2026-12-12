// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;

namespace NCode.Jose;

/// <summary>
/// Validates <see cref="JoseSerializerOptions"/> when the host starts, so a decompression limit that would refuse every
/// compressed JWE stops the host rather than a later decode.
/// </summary>
internal class JoseSerializerOptionsValidator : IValidateOptions<JoseSerializerOptions>
{
    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, JoseSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var maxDecompressedSizeBytes = options.MaxDecompressedSizeBytes;
        if (maxDecompressedSizeBytes < 1)
            return ValidateOptionsResult.Fail(
                $"{nameof(JoseSerializerOptions)}.{nameof(JoseSerializerOptions.MaxDecompressedSizeBytes)} must be at least 1; it is {maxDecompressedSizeBytes}."
            );

        return ValidateOptionsResult.Success;
    }
}
