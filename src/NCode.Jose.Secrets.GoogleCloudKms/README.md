<!-- template:package-header -->
# NCode.Jose.Secrets.GoogleCloudKms

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jose.Secrets.GoogleCloudKms%2FNCode.Jose.Secrets.GoogleCloudKms.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose.Secrets.GoogleCloudKms#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The opt-in Google Cloud Key Management Service remote key provider of the NCode.Jose key model. It holds signing and
encryption keys in the service, creates them there, signs, decrypts and agrees with them and destroys them. Credentials
come from Application Default Credentials, never from configuration.

## Registration

`builder.AddGoogleCloudKmsRemoteKeyProvider(configuration)` extends the `IServiceBuilder<SecretsLibrary>` that
`AddSecretsLibrary()` returns and binds the `SecretProtection:RemoteKeyProviders:GoogleCloudKms` section strictly,
validated when the host starts; `AddGoogleCloudKmsRemoteKeyProviderIfConfigured(configuration)` registers it only when
that section exists.

`LabelPrefix` names the application that owns the keys and is required when `KeyRing` is set: 1 to 32 lowercase letters
and digits in groups separated by single hyphens, beginning with a letter, such as `my-app`. The provider labels each
crypto key it creates `<LabelPrefix>-group`, `<LabelPrefix>-algorithm` and `<LabelPrefix>-deployment`. It lists only
the crypto keys whose labels carry the prefix, so two applications in one key ring never list each other's keys.
Retagging writes the `<LabelPrefix>-deployment` label on the crypto key of the version that the identifier names,
whether or not that crypto key carries the prefix.

The service's client seam, `IGoogleCloudKmsClientFactory`, and the key name and checksum helpers,
`GoogleCloudKmsKeyName` and `GoogleCloudKmsChecksum`, are public.

## Related Packages

- `NCode.Jose.Secrets` resolves the remote keys this package holds.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [Remote keys](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/capabilities/remote-keys.md)
- [Encryption at rest](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/capabilities/encryption-at-rest.md)
- [ADR-1569](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md):
  each key management service has a remote-key provider package whose client is its public seam.
- [ADR-1574](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1574-a-remote-key-provider-names-the-keys-it-creates-under-a-prefix-the-host-configures.md):
  a remote key provider names the keys it creates under a prefix the host configures.
- [NCodeGroup/identity ADR-1471](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1471-a-tenants-signing-and-encryption-keys-can-be-held-in-a-key-management-service.md):
  a tenant's signing and encryption keys can be held in a key management service.
- [NCodeGroup/identity ADR-1479](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1479-a-protocol-clients-and-a-bffs-keys-can-be-held-in-a-key-management-service.md):
  a protocol client's and a BFF's keys can be held in a key management service.
- [NCodeGroup/identity ADR-1478](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1478-a-background-job-destroys-the-key-management-service-keys-that-no-stored-secret-names.md):
  a background job destroys the key management service keys that no stored secret names.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
