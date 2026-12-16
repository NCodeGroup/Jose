// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;

namespace NCode.Jose;

/// <summary>
/// Validates <see cref="JoseSerializerOptions"/> when the host starts, so a limit that would refuse every compressed
/// JWE, or every JWS or JWE in the JSON serialization, stops the host rather than a later decode.
/// </summary>
internal class JoseSerializerOptionsValidator : IValidateOptions<JoseSerializerOptions>
{
    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, JoseSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        // Every limit is checked, so one failure names each limit below 1.
        List<string> failures = [];
        Check(
            failures,
            nameof(JoseSerializerOptions.MaxDecompressedSizeBytes),
            options.MaxDecompressedSizeBytes
        );
        Check(failures, nameof(JoseSerializerOptions.MaxSignatures), options.MaxSignatures);
        Check(failures, nameof(JoseSerializerOptions.MaxRecipients), options.MaxRecipients);

        return failures.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    /// <summary>
    /// Adds a failure that names a limit and its value when the limit is below 1.
    /// </summary>
    /// <param name="failures">The failures found so far.</param>
    /// <param name="property">The name of the limit's property.</param>
    /// <param name="value">The limit's value.</param>
    private static void Check(List<string> failures, string property, int value)
    {
        if (value < 1)
            failures.Add(
                $"{nameof(JoseSerializerOptions)}.{property} must be at least 1; it is {value}."
            );
    }
}
