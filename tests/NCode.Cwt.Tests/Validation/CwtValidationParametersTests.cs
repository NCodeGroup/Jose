// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt.Validation;
using NCode.Secrets.Keys;

namespace NCode.Cwt.Tests.Validation;

// The parameters copy each collection into an immutable array when it is set, so a change to the caller's
// collection afterwards changes nothing, and refuse a null one that isn't nullable (ADR-1680 decision 6).
public class CwtValidationParametersTests
{
    private const string Issuer = "coap://as.example.com";
    private const int Es256 = CoseAlgorithmIdentifiers.Es256;
    private const string Audience = "coap://light.example.com";
    private const int PrivateHeaderLabel = -65537;
    private const string NullValueMessage = "Value cannot be null. (Parameter 'value')";

    #region ValidAlgorithms Property Tests

    [Fact]
    public void ValidAlgorithms_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        List<int> algorithms = [Es256];
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = algorithms,
            ValidIssuers = [Issuer],
        };

        algorithms.Add(CoseAlgorithmIdentifiers.HmacSha256);

        Assert.Equal(Es256, Assert.Single(parameters.ValidAlgorithms));
    }

    [Fact]
    public void ValidAlgorithms_WhenSet_HoldsAnImmutableArray()
    {
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
        };

        Assert.IsType<ImmutableArray<int>>(parameters.ValidAlgorithms);
    }

    [Fact]
    public void ValidAlgorithms_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CwtValidationParameters { ValidAlgorithms = null!, ValidIssuers = [Issuer] }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion

    #region ValidIssuers Property Tests

    [Fact]
    public void ValidIssuers_WhenSet_HoldsAnImmutableArray()
    {
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
        };

        Assert.IsType<ImmutableArray<string>>(parameters.ValidIssuers);
    }

    [Fact]
    public void ValidIssuers_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CwtValidationParameters { ValidAlgorithms = [Es256], ValidIssuers = null! }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion

    #region ValidationKeys Property Tests

    [Fact]
    public async Task ValidationKeys_WhenSet_HoldsAnImmutableArray()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
            ValidationKeys = [host.EcPublicKey("one")],
        };

        Assert.IsType<ImmutableArray<SecretKey>>(parameters.ValidationKeys);
    }

    [Fact]
    public void ValidationKeys_WhenNull_StaysNull()
    {
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
            ValidationKeys = null,
        };

        Assert.Null(parameters.ValidationKeys);
    }

    [Fact]
    public async Task ValidationKeys_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        await using var host = new CwtTestHost();
        var key = host.EcPublicKey("one");
        List<SecretKey> keys = [key];
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
            ValidationKeys = keys,
        };

        keys.Clear();

        Assert.NotNull(parameters.ValidationKeys);
        Assert.Same(key, Assert.Single(parameters.ValidationKeys));
    }

    #endregion

    #region ValidAudiences Property Tests

    [Fact]
    public void ValidAudiences_WhenSet_HoldsAnImmutableArray()
    {
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
            ValidAudiences = [Audience],
        };

        Assert.IsType<ImmutableArray<string>>(parameters.ValidAudiences);
    }

    [Fact]
    public void ValidAudiences_WhenNull_StaysNull()
    {
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
            ValidAudiences = null,
        };

        Assert.Null(parameters.ValidAudiences);
    }

    #endregion

    #region DecryptionKeys Property Tests

    [Fact]
    public async Task DecryptionKeys_WhenSet_HoldsAnImmutableArray()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
            DecryptionKeys = [host.Aes()],
        };

        Assert.IsType<ImmutableArray<SecretKey>>(parameters.DecryptionKeys);
    }

    [Fact]
    public void DecryptionKeys_WhenNull_StaysNull()
    {
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
            DecryptionKeys = null,
        };

        Assert.Null(parameters.DecryptionKeys);
    }

    #endregion

    #region ValidContentEncryptionAlgorithms Property Tests

    [Fact]
    public void ValidContentEncryptionAlgorithms_WhenSet_HoldsAnImmutableArray()
    {
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
            ValidContentEncryptionAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
        };

        Assert.IsType<ImmutableArray<int>>(parameters.ValidContentEncryptionAlgorithms);
    }

    [Fact]
    public void ValidContentEncryptionAlgorithms_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CwtValidationParameters
            {
                ValidAlgorithms = [Es256],
                ValidIssuers = [Issuer],
                ValidContentEncryptionAlgorithms = null!,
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
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
            ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.A128Kw],
        };

        Assert.IsType<ImmutableArray<int>>(parameters.ValidKeyDistributionAlgorithms);
    }

    [Fact]
    public void ValidKeyDistributionAlgorithms_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CwtValidationParameters
            {
                ValidAlgorithms = [Es256],
                ValidIssuers = [Issuer],
                ValidKeyDistributionAlgorithms = null!,
            }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion

    #region SenderKeys Property Tests

    [Fact]
    public void SenderKeys_ByDefault_IsEmpty()
    {
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
        };

        Assert.Empty(parameters.SenderKeys);
    }

    [Fact]
    public async Task SenderKeys_WhenSet_HoldsAnImmutableArray()
    {
        await using var host = new CwtTestHost();
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
            SenderKeys = [host.EcPublicKey("sender")],
        };

        Assert.IsType<ImmutableArray<SecretKey>>(parameters.SenderKeys);
    }

    [Fact]
    public void SenderKeys_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CwtValidationParameters
            {
                ValidAlgorithms = [Es256],
                ValidIssuers = [Issuer],
                SenderKeys = null!,
            }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion

    #region RequiredClaims Property Tests

    [Fact]
    public void RequiredClaims_WhenSet_HoldsAnImmutableArray()
    {
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
            RequiredClaims = [CwtClaimKeys.Subject],
        };

        Assert.IsType<ImmutableArray<CoseLabel>>(parameters.RequiredClaims);
    }

    [Fact]
    public void RequiredClaims_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CwtValidationParameters
            {
                ValidAlgorithms = [Es256],
                ValidIssuers = [Issuer],
                RequiredClaims = null!,
            }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    [Fact]
    public void RequiredClaims_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        List<CoseLabel> claims = [CwtClaimKeys.Subject];
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
            RequiredClaims = claims,
        };

        claims.Clear();

        Assert.Equal(new CoseLabel(CwtClaimKeys.Subject), Assert.Single(parameters.RequiredClaims));
    }

    #endregion

    #region UnderstoodCriticalHeaders Property Tests

    [Fact]
    public void UnderstoodCriticalHeaders_WhenSet_HoldsAnImmutableArray()
    {
        var parameters = new CwtValidationParameters
        {
            ValidAlgorithms = [Es256],
            ValidIssuers = [Issuer],
            UnderstoodCriticalHeaders = [new CoseLabel(PrivateHeaderLabel)],
        };

        Assert.IsType<ImmutableArray<CoseLabel>>(parameters.UnderstoodCriticalHeaders);
    }

    [Fact]
    public void UnderstoodCriticalHeaders_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CwtValidationParameters
            {
                ValidAlgorithms = [Es256],
                ValidIssuers = [Issuer],
                UnderstoodCriticalHeaders = null!,
            }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion
}
