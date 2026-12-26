// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose.Algorithms;
using NCode.Jose.Algorithms.AuthenticatedEncryption;
using NCode.Jose.Algorithms.KeyManagement;
using NCode.Jose.Credentials;
using NCode.Jose.Tests.Algorithms.Signature;
using NCode.Secrets;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests.Credentials;

public class DefaultCredentialSelectorTests : BaseTests
{
    private static DateTimeOffset Now { get; } = new(2026, 11, 4, 12, 0, 0, TimeSpan.Zero);

    private static EccSecretKey CreateKey(ECCurve curve, string keyId) =>
        CreateKey(curve, new KeyMetadata { KeyId = keyId });

    private static EccSecretKey CreateKey(ECCurve curve, KeyMetadata metadata)
    {
        using var key = ECDsa.Create(curve);
        return SecretKeyFactory.CreateEcc(metadata, key);
    }

    private static DefaultAlgorithmCollection CreateEs256Collection() =>
        new([
            EccSignatureAlgorithmFactory.Create(
                AlgorithmNames.DigitalSignature.EcdsaSha256,
                ECCurve.NamedCurves.nistP256,
                HashAlgorithmName.SHA256
            ),
        ]);

    private static RsaSecretKey CreateRsaKey(KeyMetadata metadata)
    {
        using var key = RSA.Create(2048);
        return SecretKeyFactory.CreateRsa(metadata, key);
    }

    private static DefaultAlgorithmCollection CreateRsaOaepCollection() =>
        new([
            new RsaOaepKeyManagementAlgorithm(
                AlgorithmNames.KeyManagement.RsaOaep,
                HashAlgorithmName.SHA1
            ),
            new AesGcmAuthenticatedEncryptionAlgorithm(
                AlgorithmNames.AuthenticatedEncryption.Aes128Gcm,
                128
            ),
        ]);

    private static DefaultCredentialSelector CreateSelector() => new(new FakeTimeProvider(Now));

    private static bool TryGetRsaOaepCredentials(
        IReadOnlyCollection<SecretKey> candidateKeys,
        out JoseEncryptionCredentials? credentials
    ) =>
        CreateSelector()
            .TryGetEncryptionCredentials(
                CreateRsaOaepCollection(),
                [AlgorithmNames.KeyManagement.RsaOaep],
                [AlgorithmNames.AuthenticatedEncryption.Aes128Gcm],
                [],
                candidateKeys,
                out credentials
            );

    #region TryGetSigningCredentials Tests

    [Fact]
    public void TryGetSigningCredentials_WhenTwoKeysAreCompatible_SelectsTheFirst()
    {
        var firstKey = CreateKey(ECCurve.NamedCurves.nistP256, "first");
        var secondKey = CreateKey(ECCurve.NamedCurves.nistP256, "second");

        var result = CreateSelector()
            .TryGetSigningCredentials(
                CreateEs256Collection(),
                ["ES256"],
                [firstKey, secondKey],
                out var credentials
            );

        Assert.True(result);
        Assert.NotNull(credentials);
        Assert.Same(firstKey, credentials.SecretKey);
    }

    [Fact]
    public void TryGetSigningCredentials_WhenFirstKeyHasWrongCurve_SelectsMatchingCurveKey()
    {
        var collection = new DefaultAlgorithmCollection([
            EccSignatureAlgorithmFactory.Create(
                AlgorithmNames.DigitalSignature.EcdsaSha256,
                ECCurve.NamedCurves.nistP256,
                HashAlgorithmName.SHA256
            ),
        ]);
        var wrongCurveKey = CreateKey(ECCurve.NamedCurves.brainpoolP256r1, "brainpool");
        var p256Key = CreateKey(ECCurve.NamedCurves.nistP256, "p256");

        var selector = CreateSelector();
        var result = selector.TryGetSigningCredentials(
            collection,
            ["ES256"],
            [wrongCurveKey, p256Key],
            out var credentials
        );

        Assert.True(result);
        Assert.NotNull(credentials);
        Assert.Same(p256Key, credentials.SecretKey);
    }

    [Fact]
    public void TryGetSigningCredentials_WhenTheFirstKeyIsNotActiveYet_SelectsTheActiveKey()
    {
        // The upcoming key is published ahead of its activation and fits the algorithm, yet it signs nothing until
        // it activates (ADR-1579 decision 3).
        var upcomingKey = CreateKey(
            ECCurve.NamedCurves.nistP256,
            new KeyMetadata { KeyId = "upcoming", ActivatesWhen = Now.AddSeconds(1) }
        );
        var activeKey = CreateKey(
            ECCurve.NamedCurves.nistP256,
            new KeyMetadata { KeyId = "active", ActivatesWhen = Now }
        );

        var result = CreateSelector()
            .TryGetSigningCredentials(
                CreateEs256Collection(),
                ["ES256"],
                [upcomingKey, activeKey],
                out var credentials
            );

        Assert.True(result);
        Assert.NotNull(credentials);
        Assert.Same(activeKey, credentials.SecretKey);
    }

    [Fact]
    public void TryGetSigningCredentials_WhenTheFirstKeyIsRetired_SelectsTheActiveKey()
    {
        var retiredKey = CreateKey(
            ECCurve.NamedCurves.nistP256,
            new KeyMetadata
            {
                KeyId = "retired",
                RetiresWhen = Now,
                ExpiresWhen = Now.AddDays(7),
            }
        );
        var activeKey = CreateKey(
            ECCurve.NamedCurves.nistP256,
            new KeyMetadata { KeyId = "active", RetiresWhen = Now.AddSeconds(1) }
        );

        var result = CreateSelector()
            .TryGetSigningCredentials(
                CreateEs256Collection(),
                ["ES256"],
                [retiredKey, activeKey],
                out var credentials
            );

        Assert.True(result);
        Assert.NotNull(credentials);
        Assert.Same(activeKey, credentials.SecretKey);
    }

    [Fact]
    public void TryGetSigningCredentials_WhenEveryKeyIsExpired_SelectsNone()
    {
        var expiredKey = CreateKey(
            ECCurve.NamedCurves.nistP256,
            new KeyMetadata { KeyId = "expired", ExpiresWhen = Now }
        );

        var result = CreateSelector()
            .TryGetSigningCredentials(
                CreateEs256Collection(),
                ["ES256"],
                [expiredKey],
                out var credentials
            );

        Assert.False(result);
        Assert.Null(credentials);
    }

    [Fact]
    public void TryGetSigningCredentials_WhenALaterKeyActivatedLast_SelectsTheLaterKey()
    {
        // Of the active keys that fit, the selector takes the current key, the one that activated last, whatever
        // the candidates' order (ADR-1722).
        var firstKey = CreateKey(
            ECCurve.NamedCurves.nistP256,
            new KeyMetadata { KeyId = "first", ActivatesWhen = Now.AddDays(-2) }
        );
        var laterKey = CreateKey(
            ECCurve.NamedCurves.nistP256,
            new KeyMetadata { KeyId = "later", ActivatesWhen = Now.AddDays(-1) }
        );

        var result = CreateSelector()
            .TryGetSigningCredentials(
                CreateEs256Collection(),
                ["ES256"],
                [firstKey, laterKey],
                out var credentials
            );

        Assert.True(result);
        Assert.NotNull(credentials);
        Assert.Same(laterKey, credentials.SecretKey);
    }

    [Fact]
    public void TryGetSigningCredentials_WhenTheFirstKeyHasNoActivation_SelectsTheActivatedKey()
    {
        // A key without an activation instant counts as the earliest to activate.
        var undatedKey = CreateKey(ECCurve.NamedCurves.nistP256, "undated");
        var activatedKey = CreateKey(
            ECCurve.NamedCurves.nistP256,
            new KeyMetadata { KeyId = "activated", ActivatesWhen = Now.AddDays(-1) }
        );

        var result = CreateSelector()
            .TryGetSigningCredentials(
                CreateEs256Collection(),
                ["ES256"],
                [undatedKey, activatedKey],
                out var credentials
            );

        Assert.True(result);
        Assert.NotNull(credentials);
        Assert.Same(activatedKey, credentials.SecretKey);
    }

    [Fact]
    public void TryGetSigningCredentials_WhenTwoKeysActivatedTogether_SelectsTheFirst()
    {
        var activatesWhen = Now.AddDays(-1);
        var firstKey = CreateKey(
            ECCurve.NamedCurves.nistP256,
            new KeyMetadata { KeyId = "first", ActivatesWhen = activatesWhen }
        );
        var secondKey = CreateKey(
            ECCurve.NamedCurves.nistP256,
            new KeyMetadata { KeyId = "second", ActivatesWhen = activatesWhen }
        );

        var result = CreateSelector()
            .TryGetSigningCredentials(
                CreateEs256Collection(),
                ["ES256"],
                [firstKey, secondKey],
                out var credentials
            );

        Assert.True(result);
        Assert.NotNull(credentials);
        Assert.Same(firstKey, credentials.SecretKey);
    }

    [Fact]
    public void TryGetSigningCredentials_WhenTheKeyThatActivatedLastHasWrongCurve_SelectsMatchingCurveKey()
    {
        var p256Key = CreateKey(
            ECCurve.NamedCurves.nistP256,
            new KeyMetadata { KeyId = "p256", ActivatesWhen = Now.AddDays(-2) }
        );
        var wrongCurveKey = CreateKey(
            ECCurve.NamedCurves.brainpoolP256r1,
            new KeyMetadata { KeyId = "brainpool", ActivatesWhen = Now.AddDays(-1) }
        );

        var result = CreateSelector()
            .TryGetSigningCredentials(
                CreateEs256Collection(),
                ["ES256"],
                [p256Key, wrongCurveKey],
                out var credentials
            );

        Assert.True(result);
        Assert.NotNull(credentials);
        Assert.Same(p256Key, credentials.SecretKey);
    }

    [Fact]
    public void TryGetSigningCredentials_WhenTheKeyThatActivatedLastIsPublicOnly_SelectsThePrivateKey()
    {
        // A public-only key, such as another issuer's key held to verify its tokens, never signs (ADR-1722).
        var privateKey = CreateKey(
            ECCurve.NamedCurves.nistP256,
            new KeyMetadata { KeyId = "private", ActivatesWhen = Now.AddDays(-2) }
        );
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var publicKey = SecretKeyFactory.CreateEccPublicKey(
            new KeyMetadata { KeyId = "public", ActivatesWhen = Now.AddDays(-1) },
            ecdsa
        );

        var result = CreateSelector()
            .TryGetSigningCredentials(
                CreateEs256Collection(),
                ["ES256"],
                [publicKey, privateKey],
                out var credentials
            );

        Assert.True(result);
        Assert.NotNull(credentials);
        Assert.Same(privateKey, credentials.SecretKey);
    }

    [Fact]
    public void TryGetSigningCredentials_WhenAKeyOfALaterPreferredAlgorithmActivatedLast_SelectsTheFirstAlgorithmsKey()
    {
        // The caller's algorithm preference outranks how recently a key activated.
        var collection = new DefaultAlgorithmCollection([
            EccSignatureAlgorithmFactory.Create(
                AlgorithmNames.DigitalSignature.EcdsaSha256,
                ECCurve.NamedCurves.nistP256,
                HashAlgorithmName.SHA256
            ),
            EccSignatureAlgorithmFactory.Create(
                AlgorithmNames.DigitalSignature.EcdsaSha384,
                ECCurve.NamedCurves.nistP384,
                HashAlgorithmName.SHA384
            ),
        ]);
        var es256Key = CreateKey(
            ECCurve.NamedCurves.nistP256,
            new KeyMetadata { KeyId = "es256", ActivatesWhen = Now.AddDays(-2) }
        );
        var es384Key = CreateKey(
            ECCurve.NamedCurves.nistP384,
            new KeyMetadata { KeyId = "es384", ActivatesWhen = Now.AddDays(-1) }
        );

        var result = CreateSelector()
            .TryGetSigningCredentials(
                collection,
                ["ES256", "ES384"],
                [es384Key, es256Key],
                out var credentials
            );

        Assert.True(result);
        Assert.NotNull(credentials);
        Assert.Same(es256Key, credentials.SecretKey);
    }

    [Fact]
    public void TryGetSigningCredentials_WhenTheFirstKeyDeclaresAnotherUse_SelectsTheNext()
    {
        var encryptionKey = CreateKey(
            ECCurve.NamedCurves.nistP256,
            new KeyMetadata { KeyId = "encryption", Use = SecretKeyUses.Encryption }
        );
        var signingKey = CreateKey(
            ECCurve.NamedCurves.nistP256,
            new KeyMetadata { KeyId = "signing", Use = SecretKeyUses.Signature }
        );

        var result = CreateSelector()
            .TryGetSigningCredentials(
                CreateEs256Collection(),
                ["ES256"],
                [encryptionKey, signingKey],
                out var credentials
            );

        Assert.True(result);
        Assert.NotNull(credentials);
        Assert.Same(signingKey, credentials.SecretKey);
    }

    [Fact]
    public void TryGetSigningCredentials_WhenTheFirstKeyIsRestrictedToAnotherAlgorithm_SelectsTheNext()
    {
        var es384Key = CreateKey(
            ECCurve.NamedCurves.nistP256,
            new KeyMetadata { KeyId = "es384", Algorithm = "ES384" }
        );
        var es256Key = CreateKey(
            ECCurve.NamedCurves.nistP256,
            new KeyMetadata { KeyId = "es256", Algorithm = "ES256" }
        );

        var result = CreateSelector()
            .TryGetSigningCredentials(
                CreateEs256Collection(),
                ["ES256"],
                [es384Key, es256Key],
                out var credentials
            );

        Assert.True(result);
        Assert.NotNull(credentials);
        Assert.Same(es256Key, credentials.SecretKey);
    }

    #endregion

    #region TryGetEncryptionCredentials Tests

    [Fact]
    public void TryGetEncryptionCredentials_WhenTheFirstKeyIsNotActiveYet_SelectsTheActiveKey()
    {
        // The active window gates encryption as it gates signing: a client encrypts to the key the server prefers,
        // so a key published ahead of its activation is not preferred until it activates.
        var upcomingKey = CreateRsaKey(
            new KeyMetadata { KeyId = "upcoming", ActivatesWhen = Now.AddSeconds(1) }
        );
        var activeKey = CreateRsaKey(new KeyMetadata { KeyId = "active", ActivatesWhen = Now });

        var result = TryGetRsaOaepCredentials([upcomingKey, activeKey], out var credentials);

        Assert.True(result);
        Assert.NotNull(credentials);
        Assert.Same(activeKey, credentials.SecretKey);
    }

    [Fact]
    public void TryGetEncryptionCredentials_WhenTheFirstKeyIsRetired_SelectsTheActiveKey()
    {
        var retiredKey = CreateRsaKey(
            new KeyMetadata
            {
                KeyId = "retired",
                RetiresWhen = Now,
                ExpiresWhen = Now.AddDays(7),
            }
        );
        var activeKey = CreateRsaKey(
            new KeyMetadata { KeyId = "active", RetiresWhen = Now.AddSeconds(1) }
        );

        var result = TryGetRsaOaepCredentials([retiredKey, activeKey], out var credentials);

        Assert.True(result);
        Assert.NotNull(credentials);
        Assert.Same(activeKey, credentials.SecretKey);
    }

    [Fact]
    public void TryGetEncryptionCredentials_WhenALaterKeyActivatedLast_SelectsTheLaterKey()
    {
        var firstKey = CreateRsaKey(
            new KeyMetadata { KeyId = "first", ActivatesWhen = Now.AddDays(-2) }
        );
        var laterKey = CreateRsaKey(
            new KeyMetadata { KeyId = "later", ActivatesWhen = Now.AddDays(-1) }
        );

        var result = TryGetRsaOaepCredentials([firstKey, laterKey], out var credentials);

        Assert.True(result);
        Assert.NotNull(credentials);
        Assert.Same(laterKey, credentials.SecretKey);
    }

    [Fact]
    public void TryGetEncryptionCredentials_WhenTheKeyIsPublicOnly_SelectsIt()
    {
        // Key management encrypts to the recipient's public key, so encryption needs no private half.
        using var rsa = RSA.Create(2048);
        var publicKey = SecretKeyFactory.CreateRsaPublicKey(
            new KeyMetadata { KeyId = "public" },
            rsa
        );

        var result = TryGetRsaOaepCredentials([publicKey], out var credentials);

        Assert.True(result);
        Assert.NotNull(credentials);
        Assert.Same(publicKey, credentials.SecretKey);
    }

    [Fact]
    public void TryGetEncryptionCredentials_WhenEveryKeyIsExpired_SelectsNone()
    {
        var expiredKey = CreateRsaKey(new KeyMetadata { KeyId = "expired", ExpiresWhen = Now });

        var result = TryGetRsaOaepCredentials([expiredKey], out var credentials);

        Assert.False(result);
        Assert.Null(credentials);
    }

    #endregion
}
