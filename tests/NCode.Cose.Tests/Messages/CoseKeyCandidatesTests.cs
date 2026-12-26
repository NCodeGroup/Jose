// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose.Keys;
using NCode.Cose.Messages;
using NCode.Secrets;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.Messages;

public class CoseKeyCandidatesTests
{
    private const string AlgorithmName = "HS256";

    private static DateTimeOffset Now { get; } = CoseTestHost.StartTime;

    private static TimeSpan ClockSkew { get; } = TimeSpan.FromMinutes(5);

    private static SecretKey CreateKey(CoseTestHost host, KeyMetadata metadata) =>
        host.KeyFactory.CreateSymmetric(metadata, CoseTestKeys.Hex(CoseTestKeys.HmacKey));

    private static List<SecretKey> Select(
        IEnumerable<SecretKey> keys,
        ReadOnlyMemory<byte>? keyId = null
    ) =>
        CoseKeyCandidates.Select(
            keys,
            keyId,
            AlgorithmName,
            static _ => true,
            SecretKeyUses.Signature,
            Now,
            ClockSkew
        );

    #region Select Tests

    [Fact]
    public async Task Select_WhenAKeyDeclaresAnotherUse_LeavesItOut()
    {
        await using var host = new CoseTestHost();
        var otherUseKey = CreateKey(
            host,
            new KeyMetadata { KeyId = "enc", Use = SecretKeyUses.Encryption }
        );
        var anyUseKey = CreateKey(host, new KeyMetadata { KeyId = "any" });

        var candidates = Select([otherUseKey, anyUseKey]);

        Assert.Equal([anyUseKey], candidates);
    }

    [Fact]
    public async Task Select_WhenAKeyIsRestrictedToAnotherAlgorithm_LeavesItOut()
    {
        await using var host = new CoseTestHost();
        var otherAlgorithmKey = CreateKey(
            host,
            new KeyMetadata { KeyId = "hs384", Algorithm = "HS384" }
        );
        var sameAlgorithmKey = CreateKey(
            host,
            new KeyMetadata { KeyId = "hs256", Algorithm = AlgorithmName }
        );

        var candidates = Select([otherAlgorithmKey, sameAlgorithmKey]);

        Assert.Equal([sameAlgorithmKey], candidates);
    }

    [Fact]
    public async Task Select_WhenAKeyExpiredWithinTheClockSkew_KeepsIt()
    {
        await using var host = new CoseTestHost();
        var key = CreateKey(
            host,
            new KeyMetadata { KeyId = "recent", ExpiresWhen = Now - TimeSpan.FromMinutes(1) }
        );

        var candidates = Select([key]);

        Assert.Equal([key], candidates);
    }

    [Fact]
    public async Task Select_WhenAKeyExpiredPastTheClockSkew_LeavesItOut()
    {
        await using var host = new CoseTestHost();
        var key = CreateKey(
            host,
            new KeyMetadata { KeyId = "old", ExpiresWhen = Now - TimeSpan.FromMinutes(6) }
        );

        var candidates = Select([key]);

        Assert.Empty(candidates);
    }

    [Fact]
    public async Task Select_WhenAKeyIsNull_SkipsIt()
    {
        await using var host = new CoseTestHost();
        var key = CreateKey(host, new KeyMetadata { KeyId = "held" });

        var candidates = Select([null!, key]);

        Assert.Equal([key], candidates);
    }

    [Fact]
    public async Task Select_WhenTheLayerNamesAKeyId_PutsItsKeysFirstAndLeavesOutOtherIdentifiedKeys()
    {
        await using var host = new CoseTestHost();
        var unidentifiedKey = CreateKey(host, new KeyMetadata());
        var otherKey = CreateKey(host, new KeyMetadata { KeyId = "other" });
        var namedKey = CreateKey(host, new KeyMetadata { KeyId = "named" });

        var candidates = Select(
            [unidentifiedKey, otherKey, namedKey],
            CoseKeyIdentifiers.GetBytes("named")
        );

        Assert.Equal([namedKey, unidentifiedKey], candidates);
    }

    #endregion
}
