# 1540. A secret key's private material stays encrypted in memory under a per-process AES-GCM key behind the key model's seam

- **Status:** Moved to [NCodeGroup/Secrets ADR-1540](https://github.com/NCodeGroup/Secrets/blob/v0.1.0/docs/decisions/1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md)
- **Date:** 2026-12-03
- **Deciders:** NCode Group

## Context

Every `SecretKey` that holds private material, the default RSA, EC, AKP and symmetric keys and the EdDSA package's OKP
keys, holds it for the key's lifetime and reads it for each use. ASP.NET Core Data Protection's `IDataProtector`,
through `NCode.Extensions.DataProtection` under an `EphemeralDataProtectionProvider`, can protect it, at the cost of
carrying ASP.NET Core Data Protection into the key model and the EdDSA package.

Data Protection's span interface, `ISpanDataProtector`, ships only in a Data Protection release that is not an LTS
release, and the product targets LTS releases only
([project-template ADR-0155](project-template/0155-dotnet-code-targets-only-lts-releases-and-prose-names-no-dotnet-version.md)),
so it is out of reach until [NCodeGroup/identity#1011](https://github.com/NCodeGroup/identity/issues/1011).

Sensitive buffers are rented from `BufferFactory`, pinned and zeroed on return
([ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md)).

## Decision

**A secret key's private material stays encrypted in memory. The key model owns the seam that protects it,
`ISecretKeyMaterialProtector`, which reads a span and writes into the caller's span; its default is AES-256-GCM under a
random key made once per process, and no package of the product references ASP.NET Core Data Protection.**

1. **Why it is encrypted.** Defence in depth: a memory dump, a crash report, a swap or hibernation file, or a heap page
   the garbage collector copied holds ciphertext, and plaintext exists only in a pinned, zeroed rental for one
   operation, so reading a key from such an image takes finding the per-process key in it and applying it.
2. **What it does not protect against.** Code running in the process, which can call the seam or read the per-process
   key; and the copies a native key handle (`RSA`, `ECDsa`, `ECDiffieHellman`, `MLDsa`) makes of the plaintext while it
   is alive for an operation, which the platform's cryptographic library holds and zeroes on its own terms.
3. **The seam.** `ISecretKeyMaterialProtector` in `NCode.Jose.Secrets.Abstractions`, namespace
   `NCode.Jose.Secrets.KeyMaterial`, is what every key type, key type descriptor and the key factory take in place of
   `IDataProtector`; a key type descriptor writes the key material it generates or imports to a writer its caller
   supplies, and a caller rents a plaintext destination as sensitive. Its members:
   - `int GetProtectedLength(int plaintextLength)`
   - `int Protect(ReadOnlySpan<byte> plaintext, Span<byte> destination)`, returning the bytes written
   - `int GetPlaintextLength(int protectedLength)`
   - `int Unprotect(ReadOnlySpan<byte> protectedData, Span<byte> destination)`, returning the bytes written and throwing
     `CryptographicException` when the tag does not verify
4. **The default.** `DefaultSecretKeyMaterialProtector` in `NCode.Jose.Secrets`, registered by `AddSecretsLibrary()`
   with `TryAddSingleton`, so a replacement registered first is used: AES-256-GCM through `AesGcm`; a 32-byte key from
   `RandomNumberGenerator`, made once when the singleton is constructed, held in a pinned buffer zeroed on dispose,
   never stored or exported; a fresh 12-byte random nonce per protection and a 16-byte tag; the protected form
   `nonce ‖ ciphertext ‖ tag`, 28 bytes longer than the material. A key is protected once, when it is created or loaded,
   so a process stays far below the 2³² random nonces one AES-GCM key allows, and material protected in one process is
   unreadable in another.
5. **No Data Protection in the product.** The key model, `NCode.Jose.EdDsa` and `NCode.Jose` reference no
   `Microsoft.AspNetCore.DataProtection` package and no `NCode.Extensions.DataProtection`.

## Options considered

- **Plaintext in pinned, zeroed buffers alone.** Rejected: every dump, swap file and crash report holds every private
  key in the clear.
- **`ISpanDataProtector`.** Rejected: out of reach of the product's LTS targets until NCodeGroup/identity#1011, and it
  keeps ASP.NET Core Data Protection in a key model that console and worker consumers take.
- **`IDataProtector` under an ephemeral provider.** Rejected: it unprotects into arrays it allocates and carries Data
  Protection and its dependencies into the product.
- **Operating-system memory protection**, such as Windows' `CryptProtectMemory`. Rejected: one platform only.
- **The key model's span seam with an AES-GCM default under a random per-process key (chosen).**

## Consequences

- [NCodeGroup/identity#1014](https://github.com/NCodeGroup/identity/issues/1014) builds the seam and its default, moves
  every key type onto it, the EdDSA package's OKP keys included, and removes every `NCode.Extensions.DataProtection`
  reference and the key model's, EdDSA's and Jose's `Microsoft.AspNetCore.DataProtection` references.
- A host supplies its own protection by registering an `ISecretKeyMaterialProtector` before `AddSecretsLibrary()`, such
  as one over a hardware module.
- Smell: a key that holds private material in an unpinned array, a protector whose key comes from configuration or is
  stored, or a product package that references Data Protection.

## References

- [ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md):
  Binary data uses BufferFactory rentals with explicit sensitivity, and text only strict encodings
  — the sensitive rentals
- [ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md):
  The JOSE stack is the NCode.Jose product, and its packages are named for the specifications they implement
  — the product's package names
- [ADR-1562](1562-the-key-model-is-the-package-pair-ncode-jose-secrets-abstractions-and-ncode-jose-secrets.md): The key
  model is the package pair NCode.Jose.Secrets.Abstractions and NCode.Jose.Secrets
  — the key model's packages
- [project-template ADR-0155](project-template/0155-dotnet-code-targets-only-lts-releases-and-prose-names-no-dotnet-version.md)
  — LTS targets only
- `src/NCode.Jose.Secrets.Abstractions/KeyMaterial/ISecretKeyMaterialProtector.cs` — the seam
- `src/NCode.Jose.Secrets/KeyMaterial/DefaultSecretKeyMaterialProtector.cs` — the AES-256-GCM default
- `src/NCode.Jose.EdDsa/Keys/DefaultOkpSecretKey.cs` — an OKP key's protected material
- [NCodeGroup/identity#1011](https://github.com/NCodeGroup/identity/issues/1011) (the span interface)
- [NCodeGroup/identity#1014](https://github.com/NCodeGroup/identity/issues/1014) (the seam)
