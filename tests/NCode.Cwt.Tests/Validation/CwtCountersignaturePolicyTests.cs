// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose.Algorithms;
using NCode.Cwt.Validation;
using NCode.Secrets.Keys;

namespace NCode.Cwt.Tests.Validation;

// Each test changes the caller's collection after the policy is built (ADR-1680 decision 6).
public class CwtCountersignaturePolicyTests
{
    #region Keys Property Tests

    [Fact]
    public async Task Keys_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        await using var host = new CwtTestHost();
        var key = host.EcPublicKey("notary");
        List<SecretKey> keys = [key];
        var policy = new CwtCountersignaturePolicy
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            Keys = keys,
        };

        keys.Clear();

        Assert.Same(key, Assert.Single(policy.Keys));
    }

    [Fact]
    public void Keys_WhenNull_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() =>
            new CwtCountersignaturePolicy
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                Keys = null!,
            }
        );
    }

    #endregion
}
