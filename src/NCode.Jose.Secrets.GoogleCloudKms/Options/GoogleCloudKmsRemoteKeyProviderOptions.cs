// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Secrets.GoogleCloudKms.Options;

/// <summary>
/// Contains the options for the Google Cloud Key Management Service remote key provider, bound from the
/// <see cref="DefaultSectionName"/> configuration section.
/// </summary>
// See [NCodeGroup/identity ADR-1471](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1471-a-tenants-signing-and-encryption-keys-can-be-held-in-a-key-management-service.md).
[PublicAPI]
public sealed class GoogleCloudKmsRemoteKeyProviderOptions
{
    /// <summary>
    /// Gets the name of the configuration section the options are bound from.
    /// </summary>
    public const string DefaultSectionName = "SecretProtection:RemoteKeyProviders:GoogleCloudKms";

    /// <summary>
    /// Gets or sets the resource name of the Cloud KMS key ring in which the provider creates and lists crypto keys
    /// (<c>projects/&lt;project&gt;/locations/&lt;location&gt;/keyRings/&lt;key ring&gt;</c>). When it is not set, the
    /// provider creates and lists no keys and still reads, signs with, decrypts with and destroys the key versions each
    /// name names.
    /// </summary>
    public string? KeyRing { get; set; }

    /// <summary>
    /// Gets or sets the prefix of the keys of the labels that the provider writes on each crypto key it creates and
    /// reads to list and retag its keys, such as <c>my-app</c> for the label <c>my-app-deployment</c>: 1 to 32
    /// lowercase letters and digits in groups separated by single hyphens, beginning with a letter. It names the
    /// application that owns the keys, so no other application's keys in the key ring are listed. It is required when
    /// <see cref="KeyRing"/> is set.
    /// </summary>
    public string? LabelPrefix { get; set; }

    /// <summary>
    /// Gets or sets the Cloud KMS locations, such as <c>us-central1</c>, in which the provider may create keys. A
    /// <see cref="KeyRing"/> in a location that is not listed is refused. When it is empty, any location is allowed. A
    /// host may replace this list through post-configuration of these options.
    /// </summary>
    public List<string> AllowedLocations { get; set; } = [];

    /// <summary>
    /// Gets or sets a value indicating whether the provider creates keys with the <c>HSM</c> protection level, so the
    /// private half of a key is held in a hardware security module. When <see langword="false"/> the keys have the
    /// <c>SOFTWARE</c> protection level. The default is <see langword="true"/>.
    /// </summary>
    public bool HardwareProtected { get; set; } = true;
}
