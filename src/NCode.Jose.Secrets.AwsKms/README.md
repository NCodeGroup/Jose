<!-- template:package-header -->
# NCode.Jose.Secrets.AwsKms

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jose.Secrets.AwsKms%2FNCode.Jose.Secrets.AwsKms.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose.Secrets.AwsKms#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The opt-in AWS Key Management Service remote key provider of the NCode.Jose key model. It holds signing and encryption
keys in the service, creates them there, signs, decrypts and agrees with them and destroys them. Credentials come from
the default credential chain of the AWS SDK, never from configuration.

## Registration

`builder.AddAwsKmsRemoteKeyProvider(configuration)` extends the `IServiceBuilder<SecretsLibrary>` that
`AddSecretsLibrary()` returns and binds the `SecretProtection:RemoteKeyProviders:AwsKms` section strictly, validated
when the host starts; `AddAwsKmsRemoteKeyProviderIfConfigured(configuration)` registers it only when that section
exists.

`TagPrefix` names the application that owns the keys and is required when `Region` is set: 1 to 32 lowercase letters and
digits in groups separated by single hyphens, beginning with a letter, and not `aws`, such as `my-app`. The provider
tags each key it creates `<TagPrefix>:owner`, `<TagPrefix>:secret`, `<TagPrefix>:algorithm`, `<TagPrefix>:group` and
`<TagPrefix>:deployment`, and describes it as `<TagPrefix> key <secret> of <owner>`. It lists only the keys whose tags
carry the prefix, so two applications in one region never list each other's keys. Retagging writes the
`<TagPrefix>:deployment` tag on the key that the identifier names, whether or not that key carries the prefix.

The service's client seam, `IAwsKmsClientFactory`, and the key ARN parser, `AwsKmsKeyArn`, are public.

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
- [ADR-1576](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1576-each-remote-key-provider-creates-its-rows-keys-with-the-matching-usage-and-needs-only-the-permissions-of-its-calls.md):
  each remote key provider creates its rows' keys with the matching usage and needs only the permissions of its calls.
- [NCodeGroup/identity ADR-1479](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1479-a-protocol-clients-and-a-bffs-keys-can-be-held-in-a-key-management-service.md):
  a protocol client's and a BFF's keys can be held in a key management service.
- [ADR-1577](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1577-a-remote-key-provider-lists-only-its-configured-locations-keys-retags-a-key-by-its-identifier-and-destroys-keys-recoverably.md):
  a remote key provider lists only its configured location's keys, retags a key by its identifier, and destroys keys
  recoverably.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
