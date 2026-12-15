// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using NCode.Cose.Algorithms;
using NCode.Cwt.Validation;
using NCode.Secrets.Keys;

namespace NCode.Cwt.Tests.Validation;

// The policy copies each collection into an immutable array when it is set, so a change to the caller's collection
// afterwards changes nothing, and refuses a null one (ADR-1680 decision 6).
public class CwtCountersignaturePolicyTests
{
    private const int Es256 = CoseAlgorithmIdentifiers.Es256;
    private const string NullValueMessage = "Value cannot be null. (Parameter 'value')";

    #region ValidAlgorithms Property Tests

    [Fact]
    public void ValidAlgorithms_WhenSet_HoldsAnImmutableArray()
    {
        var policy = new CwtCountersignaturePolicy { ValidAlgorithms = [Es256], Keys = [] };

        Assert.IsType<ImmutableArray<int>>(policy.ValidAlgorithms);
    }

    [Fact]
    public void ValidAlgorithms_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CwtCountersignaturePolicy { ValidAlgorithms = null!, Keys = [] }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion

    #region Keys Property Tests

    [Fact]
    public async Task Keys_WhenSet_HoldsAnImmutableArray()
    {
        await using var host = new CwtTestHost();
        var policy = new CwtCountersignaturePolicy
        {
            ValidAlgorithms = [Es256],
            Keys = [host.EcPublicKey("notary")],
        };

        Assert.IsType<ImmutableArray<SecretKey>>(policy.Keys);
    }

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
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CwtCountersignaturePolicy { ValidAlgorithms = [Es256], Keys = null! }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion

    #region StandaloneCountersignatures Property Tests

    [Fact]
    public void StandaloneCountersignatures_WhenSet_HoldsAnImmutableArray()
    {
        var policy = new CwtCountersignaturePolicy
        {
            ValidAlgorithms = [Es256],
            Keys = [],
            StandaloneCountersignatures = [ReadOnlyMemory<byte>.Empty],
        };

        Assert.IsType<ImmutableArray<ReadOnlyMemory<byte>>>(policy.StandaloneCountersignatures);
    }

    [Fact]
    public void StandaloneCountersignatures_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CwtCountersignaturePolicy
            {
                ValidAlgorithms = [Es256],
                Keys = [],
                StandaloneCountersignatures = null!,
            }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion
}
