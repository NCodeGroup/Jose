// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Cose.Tests;

public class CoseCountersignatureContractsTests
{
    #region CoseCountersigningParameters Tests

    [Fact]
    public void CoseCountersigningParameters_Defaults_TargetTheMessage()
    {
        var options = new CoseCountersigningParameters();

        Assert.Equal(CoseCountersignatureTarget.Message, options.Target);
        Assert.True(options.ExternalAad.IsEmpty);
        Assert.Null(options.DetachedContent);
        Assert.Null(options.UntaggedMessageType);
    }

    [Fact]
    public void CoseCountersigningParameters_NullTarget_Throws()
    {
        Assert.Throws<ArgumentNullException>(() =>
            new CoseCountersigningParameters { Target = null! }
        );
    }

    #endregion

    #region CoseCountersignatureParameters Tests

    [Fact]
    public void CoseCountersignatureParameters_Defaults_AllowFiveMinutesOfSkew()
    {
        var parameters = new CoseCountersignatureParameters { ValidAlgorithms = [-7], Keys = [] };

        Assert.Equal(TimeSpan.FromMinutes(5), parameters.ClockSkew);
        Assert.Null(parameters.AbbreviatedAlgorithm);
        Assert.Empty(parameters.UnderstoodCriticalHeaders);
        Assert.Null(parameters.CertificateChainPolicy);
    }

    #endregion

    #region CoseCountersignatureResult Tests

    [Fact]
    public void CoseCountersignatureResult_WithoutAFailureCode_IsVerified()
    {
        var result = new CoseCountersignatureResult
        {
            Target = CoseCountersignatureTarget.Message,
            Index = 0,
            IsAbbreviated = false,
        };

        Assert.True(result.IsVerified);
        Assert.Null(result.FailureReason);
    }

    [Fact]
    public void CoseCountersignatureResult_WithAFailureCode_IsNotVerified()
    {
        var result = new CoseCountersignatureResult
        {
            Target = CoseCountersignatureTarget.Message,
            Index = 0,
            IsAbbreviated = false,
            FailureCode = CoseFailureCodes.InvalidSignature,
        };

        Assert.False(result.IsVerified);
    }

    #endregion
}
