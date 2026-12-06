// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;

namespace NCode.Jose.Secrets.GoogleCloudKms.Options;

/// <summary>
/// Validates the Google Cloud Key Management Service remote key provider options when the host starts, so a malformed
/// key ring name stops the host instead of failing the first time a key is created. A provider without a key ring
/// registers, and creates and lists no keys.
/// </summary>
// See [NCodeGroup/identity ADR-1471](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1471-a-tenants-signing-and-encryption-keys-can-be-held-in-a-key-management-service.md) and [NCodeGroup/identity ADR-1137](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1137-configuration-binds-strictly-and-every-option-timer-period-and-retention-is-validated-at-startup.md) (configuration is validated at startup).
internal sealed class GoogleCloudKmsRemoteKeyProviderOptionsValidator
    : IValidateOptions<GoogleCloudKmsRemoteKeyProviderOptions>
{
    /// <inheritdoc />
    public ValidateOptionsResult Validate(
        string? name,
        GoogleCloudKmsRemoteKeyProviderOptions options
    )
    {
        ArgumentNullException.ThrowIfNull(options);

        if (string.IsNullOrEmpty(options.KeyRing))
        {
            return ValidateOptionsResult.Success;
        }

        if (!GoogleCloudKmsKeyName.IsKeyRingName(options.KeyRing))
        {
            return ValidateOptionsResult.Fail(
                "SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRing must be the resource name of a Cloud KMS key ring, such as projects/my-project/locations/us-central1/keyRings/ncode-identity."
            );
        }

        if (options.AllowedLocations.Count > 0)
        {
            var location = GoogleCloudKmsKeyName.GetLocation(options.KeyRing);
            if (!options.AllowedLocations.Contains(location, StringComparer.Ordinal))
            {
                var allowedLocationsText = string.Join(", ", options.AllowedLocations);
                return ValidateOptionsResult.Fail(
                    $"SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRing must be in one of the allowed Cloud KMS locations: {allowedLocationsText}."
                );
            }
        }

        return ValidateOptionsResult.Success;
    }
}
