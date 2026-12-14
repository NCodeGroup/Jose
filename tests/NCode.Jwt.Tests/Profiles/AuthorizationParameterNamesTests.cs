// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Profiles;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1641 decision 1.
public sealed class AuthorizationParameterNamesTests
{
    #region Name Tests

    [Theory]
    [InlineData(AuthorizationParameterNames.Code, "code")]
    [InlineData(AuthorizationParameterNames.Error, "error")]
    [InlineData(AuthorizationParameterNames.ErrorDescription, "error_description")]
    [InlineData(AuthorizationParameterNames.ErrorUri, "error_uri")]
    [InlineData(AuthorizationParameterNames.RedirectUri, "redirect_uri")]
    [InlineData(AuthorizationParameterNames.Request, "request")]
    [InlineData(AuthorizationParameterNames.RequestUri, "request_uri")]
    [InlineData(AuthorizationParameterNames.ResponseType, "response_type")]
    [InlineData(AuthorizationParameterNames.State, "state")]
    public void Name_WhenRead_IsItsWireName(string parameterName, string expected)
    {
        Assert.Equal(expected, parameterName);
    }

    #endregion
}
