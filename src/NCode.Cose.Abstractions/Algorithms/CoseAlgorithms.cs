// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Jose.Algorithms;

namespace NCode.Cose.Algorithms;

/// <summary>
/// Describes the COSE algorithms this library knows, each bound to the JOSE algorithm that implements it. The instances
/// are data: <c>AddCoseLibrary</c> registers the default set, and an application registers the others, or its own, with
/// <c>AddCoseAlgorithm</c>.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1409.
[PublicAPI]
public static class CoseAlgorithms
{
    /// <summary>
    /// Gets the descriptor of ECDSA with SHA-256 over P-256 (RFC 9053 §2.1).
    /// </summary>
    public static CoseAlgorithm Es256 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.Es256,
            Name = "ES256",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.EcdsaSha256,
        };

    /// <summary>
    /// Gets the descriptor of ECDSA with SHA-384 over P-384 (RFC 9053 §2.1).
    /// </summary>
    public static CoseAlgorithm Es384 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.Es384,
            Name = "ES384",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.EcdsaSha384,
        };

    /// <summary>
    /// Gets the descriptor of ECDSA with SHA-512 over P-521 (RFC 9053 §2.1).
    /// </summary>
    public static CoseAlgorithm Es512 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.Es512,
            Name = "ES512",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.EcdsaSha512,
        };

    /// <summary>
    /// Gets the descriptor of ECDSA with SHA-256 over P-256, fully specified (RFC 9864).
    /// </summary>
    public static CoseAlgorithm Esp256 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.Esp256,
            Name = "ESP256",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.EcdsaSha256,
        };

    /// <summary>
    /// Gets the descriptor of ECDSA with SHA-384 over P-384, fully specified (RFC 9864).
    /// </summary>
    public static CoseAlgorithm Esp384 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.Esp384,
            Name = "ESP384",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.EcdsaSha384,
        };

    /// <summary>
    /// Gets the descriptor of ECDSA with SHA-512 over P-521, fully specified (RFC 9864).
    /// </summary>
    public static CoseAlgorithm Esp512 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.Esp512,
            Name = "ESP512",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.EcdsaSha512,
        };

    /// <summary>
    /// Gets the descriptor of ECDSA with SHA-256 over secp256k1 (RFC 8812).
    /// </summary>
    public static CoseAlgorithm Es256K { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.Es256K,
            Name = "ES256K",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.EcdsaSecp256k1Sha256,
        };

    /// <summary>
    /// Gets the descriptor of EdDSA over Ed25519 or Ed448 (RFC 9053 §2.2).
    /// </summary>
    public static CoseAlgorithm EdDsa { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.EdDsa,
            Name = "EdDSA",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.EdDsa,
        };

    /// <summary>
    /// Gets the descriptor of EdDSA over Ed25519, fully specified (RFC 9864).
    /// </summary>
    public static CoseAlgorithm Ed25519 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.Ed25519,
            Name = "Ed25519",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.Ed25519,
        };

    /// <summary>
    /// Gets the descriptor of EdDSA over Ed448, fully specified (RFC 9864).
    /// </summary>
    public static CoseAlgorithm Ed448 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.Ed448,
            Name = "Ed448",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.Ed448,
        };

    /// <summary>
    /// Gets the descriptor of RSASSA-PSS with SHA-256 (RFC 8230).
    /// </summary>
    public static CoseAlgorithm Ps256 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.Ps256,
            Name = "PS256",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.RsaSsaPssSha256,
        };

    /// <summary>
    /// Gets the descriptor of RSASSA-PSS with SHA-384 (RFC 8230).
    /// </summary>
    public static CoseAlgorithm Ps384 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.Ps384,
            Name = "PS384",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.RsaSsaPssSha384,
        };

    /// <summary>
    /// Gets the descriptor of RSASSA-PSS with SHA-512 (RFC 8230).
    /// </summary>
    public static CoseAlgorithm Ps512 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.Ps512,
            Name = "PS512",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.RsaSsaPssSha512,
        };

    /// <summary>
    /// Gets the descriptor of ML-DSA-44 (RFC 9964).
    /// </summary>
    public static CoseAlgorithm MlDsa44 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.MlDsa44,
            Name = "ML-DSA-44",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.MlDsa44,
        };

    /// <summary>
    /// Gets the descriptor of ML-DSA-65 (RFC 9964).
    /// </summary>
    public static CoseAlgorithm MlDsa65 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.MlDsa65,
            Name = "ML-DSA-65",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.MlDsa65,
        };

    /// <summary>
    /// Gets the descriptor of ML-DSA-87 (RFC 9964).
    /// </summary>
    public static CoseAlgorithm MlDsa87 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.MlDsa87,
            Name = "ML-DSA-87",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.MlDsa87,
        };

    /// <summary>
    /// Gets the descriptor of RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8812), offered for WebAuthn interoperability and not
    /// registered by default.
    /// </summary>
    public static CoseAlgorithm Rs256 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.Rs256,
            Name = "RS256",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.RsaSha256,
        };

    /// <summary>
    /// Gets the descriptor of RSASSA-PKCS1-v1_5 with SHA-384 (RFC 8812), offered for WebAuthn interoperability and not
    /// registered by default.
    /// </summary>
    public static CoseAlgorithm Rs384 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.Rs384,
            Name = "RS384",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.RsaSha384,
        };

    /// <summary>
    /// Gets the descriptor of RSASSA-PKCS1-v1_5 with SHA-512 (RFC 8812), offered for WebAuthn interoperability and not
    /// registered by default.
    /// </summary>
    public static CoseAlgorithm Rs512 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.Rs512,
            Name = "RS512",
            Kind = CoseAlgorithmKind.Signature,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.RsaSha512,
        };

    /// <summary>
    /// Gets the descriptor of HMAC with SHA-256 truncated to 64 bits (RFC 9053 §3.1), not registered by default because
    /// of its short tag.
    /// </summary>
    public static CoseAlgorithm HmacSha256Truncated64 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.HmacSha256Truncated64,
            Name = "HMAC 256/64",
            Kind = CoseAlgorithmKind.Mac,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.HmacSha256,
            TagSizeBytes = 8,
        };

    /// <summary>
    /// Gets the descriptor of HMAC with SHA-256 and a 256-bit tag (RFC 9053 §3.1).
    /// </summary>
    public static CoseAlgorithm HmacSha256 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.HmacSha256,
            Name = "HMAC 256/256",
            Kind = CoseAlgorithmKind.Mac,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.HmacSha256,
        };

    /// <summary>
    /// Gets the descriptor of HMAC with SHA-384 and a 384-bit tag (RFC 9053 §3.1).
    /// </summary>
    public static CoseAlgorithm HmacSha384 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.HmacSha384,
            Name = "HMAC 384/384",
            Kind = CoseAlgorithmKind.Mac,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.HmacSha384,
        };

    /// <summary>
    /// Gets the descriptor of HMAC with SHA-512 and a 512-bit tag (RFC 9053 §3.1).
    /// </summary>
    public static CoseAlgorithm HmacSha512 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.HmacSha512,
            Name = "HMAC 512/512",
            Kind = CoseAlgorithmKind.Mac,
            JoseAlgorithmName = AlgorithmNames.DigitalSignature.HmacSha512,
        };

    /// <summary>
    /// Gets the descriptor of AES-GCM with a 128-bit key (RFC 9053 §4.1).
    /// </summary>
    public static CoseAlgorithm A128Gcm { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.A128Gcm,
            Name = "A128GCM",
            Kind = CoseAlgorithmKind.ContentEncryption,
            JoseAlgorithmName = AlgorithmNames.AuthenticatedEncryption.Aes128Gcm,
        };

    /// <summary>
    /// Gets the descriptor of AES-GCM with a 192-bit key (RFC 9053 §4.1).
    /// </summary>
    public static CoseAlgorithm A192Gcm { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.A192Gcm,
            Name = "A192GCM",
            Kind = CoseAlgorithmKind.ContentEncryption,
            JoseAlgorithmName = AlgorithmNames.AuthenticatedEncryption.Aes192Gcm,
        };

    /// <summary>
    /// Gets the descriptor of AES-GCM with a 256-bit key (RFC 9053 §4.1).
    /// </summary>
    public static CoseAlgorithm A256Gcm { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.A256Gcm,
            Name = "A256GCM",
            Kind = CoseAlgorithmKind.ContentEncryption,
            JoseAlgorithmName = AlgorithmNames.AuthenticatedEncryption.Aes256Gcm,
        };

    /// <summary>
    /// Gets the descriptor of AES-CCM-16-64-128 (RFC 9053 §4.2), not registered by default because of its short tag.
    /// </summary>
    public static CoseAlgorithm AesCcm16Tag64Key128 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.AesCcm16Tag64Key128,
            Name = "AES-CCM-16-64-128",
            Kind = CoseAlgorithmKind.ContentEncryption,
            JoseAlgorithmName = "AES-CCM-16-64-128",
        };

    /// <summary>
    /// Gets the descriptor of AES-CCM-16-64-256 (RFC 9053 §4.2), not registered by default because of its short tag.
    /// </summary>
    public static CoseAlgorithm AesCcm16Tag64Key256 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.AesCcm16Tag64Key256,
            Name = "AES-CCM-16-64-256",
            Kind = CoseAlgorithmKind.ContentEncryption,
            JoseAlgorithmName = "AES-CCM-16-64-256",
        };

    /// <summary>
    /// Gets the descriptor of AES-CCM-64-64-128 (RFC 9053 §4.2), not registered by default because of its short tag.
    /// </summary>
    public static CoseAlgorithm AesCcm64Tag64Key128 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.AesCcm64Tag64Key128,
            Name = "AES-CCM-64-64-128",
            Kind = CoseAlgorithmKind.ContentEncryption,
            JoseAlgorithmName = "AES-CCM-64-64-128",
        };

    /// <summary>
    /// Gets the descriptor of AES-CCM-64-64-256 (RFC 9053 §4.2), not registered by default because of its short tag.
    /// </summary>
    public static CoseAlgorithm AesCcm64Tag64Key256 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.AesCcm64Tag64Key256,
            Name = "AES-CCM-64-64-256",
            Kind = CoseAlgorithmKind.ContentEncryption,
            JoseAlgorithmName = "AES-CCM-64-64-256",
        };

    /// <summary>
    /// Gets the descriptor of AES-CCM-16-128-128 (RFC 9053 §4.2).
    /// </summary>
    public static CoseAlgorithm AesCcm16Tag128Key128 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.AesCcm16Tag128Key128,
            Name = "AES-CCM-16-128-128",
            Kind = CoseAlgorithmKind.ContentEncryption,
            JoseAlgorithmName = "AES-CCM-16-128-128",
        };

    /// <summary>
    /// Gets the descriptor of AES-CCM-16-128-256 (RFC 9053 §4.2).
    /// </summary>
    public static CoseAlgorithm AesCcm16Tag128Key256 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.AesCcm16Tag128Key256,
            Name = "AES-CCM-16-128-256",
            Kind = CoseAlgorithmKind.ContentEncryption,
            JoseAlgorithmName = "AES-CCM-16-128-256",
        };

    /// <summary>
    /// Gets the descriptor of AES-CCM-64-128-128 (RFC 9053 §4.2).
    /// </summary>
    public static CoseAlgorithm AesCcm64Tag128Key128 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.AesCcm64Tag128Key128,
            Name = "AES-CCM-64-128-128",
            Kind = CoseAlgorithmKind.ContentEncryption,
            JoseAlgorithmName = "AES-CCM-64-128-128",
        };

    /// <summary>
    /// Gets the descriptor of AES-CCM-64-128-256 (RFC 9053 §4.2).
    /// </summary>
    public static CoseAlgorithm AesCcm64Tag128Key256 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.AesCcm64Tag128Key256,
            Name = "AES-CCM-64-128-256",
            Kind = CoseAlgorithmKind.ContentEncryption,
            JoseAlgorithmName = "AES-CCM-64-128-256",
        };

    /// <summary>
    /// Gets the descriptor of ChaCha20/Poly1305 (RFC 9053 §4.3).
    /// </summary>
    public static CoseAlgorithm ChaCha20Poly1305 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.ChaCha20Poly1305,
            Name = "ChaCha20/Poly1305",
            Kind = CoseAlgorithmKind.ContentEncryption,
            JoseAlgorithmName = "ChaCha20/Poly1305",
        };

    /// <summary>
    /// Gets the descriptor of Direct use of the recipient key as the content key (RFC 9053 §6.1.1).
    /// </summary>
    public static CoseAlgorithm Direct { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.Direct,
            Name = "direct",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = AlgorithmNames.KeyManagement.Direct,
        };

    /// <summary>
    /// Gets the descriptor of AES key wrap with a 128-bit key (RFC 9053 §6.2.1).
    /// </summary>
    public static CoseAlgorithm A128Kw { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.A128Kw,
            Name = "A128KW",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = AlgorithmNames.KeyManagement.Aes128,
        };

    /// <summary>
    /// Gets the descriptor of AES key wrap with a 192-bit key (RFC 9053 §6.2.1).
    /// </summary>
    public static CoseAlgorithm A192Kw { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.A192Kw,
            Name = "A192KW",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = AlgorithmNames.KeyManagement.Aes192,
        };

    /// <summary>
    /// Gets the descriptor of AES key wrap with a 256-bit key (RFC 9053 §6.2.1).
    /// </summary>
    public static CoseAlgorithm A256Kw { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.A256Kw,
            Name = "A256KW",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = AlgorithmNames.KeyManagement.Aes256,
        };

    /// <summary>
    /// Gets the descriptor of RSAES-OAEP with SHA-1 (RFC 8230), not registered by default because it uses SHA-1.
    /// </summary>
    public static CoseAlgorithm RsaesOaepSha1 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.RsaesOaepSha1,
            Name = "RSAES-OAEP w/ RFC 8017 default parameters",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = AlgorithmNames.KeyManagement.RsaOaep,
        };

    /// <summary>
    /// Gets the descriptor of RSAES-OAEP with SHA-256 (RFC 8230).
    /// </summary>
    public static CoseAlgorithm RsaesOaepSha256 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.RsaesOaepSha256,
            Name = "RSAES-OAEP w/ SHA-256",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = AlgorithmNames.KeyManagement.RsaOaep256,
        };

    /// <summary>
    /// Gets the descriptor of RSAES-OAEP with SHA-512 (RFC 8230).
    /// </summary>
    public static CoseAlgorithm RsaesOaepSha512 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.RsaesOaepSha512,
            Name = "RSAES-OAEP w/ SHA-512",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = AlgorithmNames.KeyManagement.RsaOaep512,
        };

    /// <summary>
    /// Gets the descriptor of ECDH-ES with HKDF and SHA-256, whose derived key is the content key (RFC 9053 §6.3.1).
    /// </summary>
    // See ADR-1735.
    public static CoseAlgorithm EcdhEsHkdf256 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.EcdhEsHkdf256,
            Name = "ECDH-ES + HKDF-256",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = AlgorithmNames.KeyManagement.EcdhEsHkdf256,
        };

    /// <summary>
    /// Gets the descriptor of ECDH-ES with HKDF and SHA-512, whose derived key is the content key (RFC 9053 §6.3.1).
    /// </summary>
    // See ADR-1735.
    public static CoseAlgorithm EcdhEsHkdf512 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.EcdhEsHkdf512,
            Name = "ECDH-ES + HKDF-512",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = AlgorithmNames.KeyManagement.EcdhEsHkdf512,
        };

    /// <summary>
    /// Gets the descriptor of ECDH-SS with HKDF and SHA-256, whose derived key is the content key (RFC 9053 §6.3.1).
    /// </summary>
    // See ADR-1742.
    public static CoseAlgorithm EcdhSsHkdf256 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.EcdhSsHkdf256,
            Name = "ECDH-SS + HKDF-256",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = AlgorithmNames.KeyManagement.EcdhSsHkdf256,
        };

    /// <summary>
    /// Gets the descriptor of ECDH-SS with HKDF and SHA-512, whose derived key is the content key (RFC 9053 §6.3.1).
    /// </summary>
    // See ADR-1742.
    public static CoseAlgorithm EcdhSsHkdf512 { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.EcdhSsHkdf512,
            Name = "ECDH-SS + HKDF-512",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = AlgorithmNames.KeyManagement.EcdhSsHkdf512,
        };

    /// <summary>Gets the descriptor of ECDH-ES with HKDF-256 and A128KW (RFC 9053 §6.4.1).</summary>
    // See ADR-1743.
    public static CoseAlgorithm EcdhEsA128Kw { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.EcdhEsA128Kw,
            Name = "ECDH-ES + A128KW",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = AlgorithmNames.KeyManagement.EcdhEsHkdf256Aes128,
        };

    /// <summary>Gets the descriptor of ECDH-ES with HKDF-256 and A192KW (RFC 9053 §6.4.1).</summary>
    // See ADR-1743.
    public static CoseAlgorithm EcdhEsA192Kw { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.EcdhEsA192Kw,
            Name = "ECDH-ES + A192KW",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = AlgorithmNames.KeyManagement.EcdhEsHkdf256Aes192,
        };

    /// <summary>Gets the descriptor of ECDH-ES with HKDF-256 and A256KW (RFC 9053 §6.4.1).</summary>
    // See ADR-1743.
    public static CoseAlgorithm EcdhEsA256Kw { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.EcdhEsA256Kw,
            Name = "ECDH-ES + A256KW",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = AlgorithmNames.KeyManagement.EcdhEsHkdf256Aes256,
        };

    /// <summary>Gets the descriptor of ECDH-SS with HKDF-256 and A128KW (RFC 9053 §6.4.1).</summary>
    // See ADR-1743.
    public static CoseAlgorithm EcdhSsA128Kw { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.EcdhSsA128Kw,
            Name = "ECDH-SS + A128KW",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = AlgorithmNames.KeyManagement.EcdhSsHkdf256Aes128,
        };

    /// <summary>Gets the descriptor of ECDH-SS with HKDF-256 and A192KW (RFC 9053 §6.4.1).</summary>
    // See ADR-1743.
    public static CoseAlgorithm EcdhSsA192Kw { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.EcdhSsA192Kw,
            Name = "ECDH-SS + A192KW",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = AlgorithmNames.KeyManagement.EcdhSsHkdf256Aes192,
        };

    /// <summary>Gets the descriptor of ECDH-SS with HKDF-256 and A256KW (RFC 9053 §6.4.1).</summary>
    // See ADR-1743.
    public static CoseAlgorithm EcdhSsA256Kw { get; } =
        new()
        {
            Identifier = CoseAlgorithmIdentifiers.EcdhSsA256Kw,
            Name = "ECDH-SS + A256KW",
            Kind = CoseAlgorithmKind.KeyDistribution,
            JoseAlgorithmName = AlgorithmNames.KeyManagement.EcdhSsHkdf256Aes256,
        };
}
