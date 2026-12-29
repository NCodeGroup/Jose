// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using NCode.Cose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests;

// The parameters copy each collection when it is set, so a change to the caller's collection afterwards changes
// nothing the serializer checks or applies, and refuse a null one (ADR-1680 decision 6 and ADR-1683).
public class CoseVerificationParametersTests
{
    /// <summary>
    /// The identifier of the ES256 signature algorithm.
    /// </summary>
    private const int Es256 = CoseAlgorithmIdentifiers.Es256;

    /// <summary>
    /// The message of the exception that refuses a null collection, which the accessor reports for its value parameter.
    /// </summary>
    private const string NullValueMessage = "Value cannot be null. (Parameter 'value')";

    #region ValidAlgorithms Property Tests

    [Fact]
    public void ValidAlgorithms_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        List<int> algorithms = [Es256];
        var parameters = new CoseVerificationParameters { ValidAlgorithms = algorithms, Keys = [] };

        algorithms.Add(CoseAlgorithmIdentifiers.HmacSha256);

        Assert.Equal(Es256, Assert.Single(parameters.ValidAlgorithms));
    }

    [Fact]
    public void ValidAlgorithms_WhenSet_HoldsAnImmutableArray()
    {
        var parameters = new CoseVerificationParameters { ValidAlgorithms = [Es256], Keys = [] };

        Assert.IsType<ImmutableArray<int>>(parameters.ValidAlgorithms);
    }

    [Fact]
    public void ValidAlgorithms_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CoseVerificationParameters { ValidAlgorithms = null!, Keys = [] }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion

    #region Keys Property Tests

    [Fact]
    public async Task Keys_WhenSet_HoldsAnImmutableArray()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.HmacKey);
        var parameters = new CoseVerificationParameters { ValidAlgorithms = [Es256], Keys = [key] };

        Assert.IsType<ImmutableArray<SecretKey>>(parameters.Keys);
    }

    [Fact]
    public void Keys_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CoseVerificationParameters { ValidAlgorithms = [Es256], Keys = null! }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion

    #region SenderKeys Property Tests

    [Fact]
    public async Task SenderKeys_WhenSet_HoldsAnImmutableArray()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y
        );
        var parameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [Es256],
            Keys = [],
            SenderKeys = [key],
        };

        Assert.IsType<ImmutableArray<SecretKey>>(parameters.SenderKeys);
    }

    [Fact]
    public void SenderKeys_WhenNotSet_IsEmpty()
    {
        var parameters = new CoseVerificationParameters { ValidAlgorithms = [Es256], Keys = [] };

        Assert.Empty(parameters.SenderKeys);
    }

    [Fact]
    public void SenderKeys_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CoseVerificationParameters
            {
                ValidAlgorithms = [Es256],
                Keys = [],
                SenderKeys = null!,
            }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion

    #region ValidKeyDistributionAlgorithms Property Tests

    [Fact]
    public void ValidKeyDistributionAlgorithms_WhenSet_HoldsAnImmutableArray()
    {
        var parameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [Es256],
            Keys = [],
            ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.Direct],
        };

        Assert.IsType<ImmutableArray<int>>(parameters.ValidKeyDistributionAlgorithms);
    }

    [Fact]
    public void ValidKeyDistributionAlgorithms_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CoseVerificationParameters
            {
                ValidAlgorithms = [Es256],
                Keys = [],
                ValidKeyDistributionAlgorithms = null!,
            }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion

    #region UnderstoodCriticalHeaders Property Tests

    [Fact]
    public void UnderstoodCriticalHeaders_WhenSet_HoldsAnImmutableArray()
    {
        var parameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [Es256],
            Keys = [],
            UnderstoodCriticalHeaders = [new CoseLabel(-65537)],
        };

        Assert.IsType<ImmutableArray<CoseLabel>>(parameters.UnderstoodCriticalHeaders);
    }

    [Fact]
    public void UnderstoodCriticalHeaders_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CoseVerificationParameters
            {
                ValidAlgorithms = [Es256],
                Keys = [],
                UnderstoodCriticalHeaders = null!,
            }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion
}
