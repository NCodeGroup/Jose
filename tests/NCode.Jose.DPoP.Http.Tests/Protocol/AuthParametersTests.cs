// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.DPoP.Http.Protocol;

namespace NCode.Jose.DPoP.Http.Tests.Protocol;

/// <summary>
/// Provides unit tests for the <see cref="AuthParameters"/> class.
/// </summary>
public class AuthParametersTests
{
    #region HasValue Tests

    [Theory]
    [InlineData("error=\"use_dpop_nonce\"")]
    [InlineData("error=use_dpop_nonce")]
    [InlineData("ERROR = \"use_dpop_nonce\"")]
    [InlineData(
        "algs=\"ES256 PS256\", error=\"use_dpop_nonce\", error_description=\"Resource server requires nonce in DPoP proof\""
    )]
    [InlineData("error=\"use\\_dpop\\_nonce\"")]
    [InlineData(" , error=\"use_dpop_nonce\" ,")]
    public void HasValue_WhenTheParameterHasTheValue_ReturnsTrue(string parameters)
    {
        var result = AuthParameters.HasValue(parameters, "error", "use_dpop_nonce");

        Assert.True(result);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("error=\"invalid_dpop_proof\"")]
    [InlineData("error=\"USE_DPOP_NONCE\"")]
    [InlineData("error_description=\"use_dpop_nonce\"")]
    [InlineData("realm=\"error=use_dpop_nonce\"")]
    public void HasValue_WhenNoParameterHasTheValue_ReturnsFalse(string? parameters)
    {
        var result = AuthParameters.HasValue(parameters, "error", "use_dpop_nonce");

        Assert.False(result);
    }

    [Theory]
    [InlineData("error=\"use_dpop_nonce")]
    [InlineData("error=\"use_dpop_nonce\" realm=\"x\"")]
    [InlineData("error=\"use_dpop_nonce\", =\"x\"")]
    [InlineData("error=\"use_dpop_nonce\", realm")]
    [InlineData("error=\"use_dpop_nonce\", realm=")]
    [InlineData("error=\"use_dpop_nonce\", realm=\"x\\")]
    public void HasValue_WhenTheParametersAreMalformed_ReturnsFalse(string parameters)
    {
        var result = AuthParameters.HasValue(parameters, "error", "use_dpop_nonce");

        Assert.False(result);
    }

    #endregion
}
