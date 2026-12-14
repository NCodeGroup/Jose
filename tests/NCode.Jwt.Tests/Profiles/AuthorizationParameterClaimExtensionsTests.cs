// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Profiles;
using NCode.Jwt.Tests.Validation;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1643 decision 7.
public sealed class AuthorizationParameterClaimExtensionsTests
{
    // The payload of the example of JARM §2.1.1: a successful authorization response.
    private const string CodeResponseJson = """
        {
          "iss": "https://accounts.example.com",
          "aud": "s6BhdRkqt3",
          "exp": 1311281970,
          "code": "PyyFaux2o7Q0YfXBU32jhw.5FXSQpvr8akv9CeRDSd0QA",
          "state": "S8NJ7uqk5fY4EjNvP_G_FtyJu6pUsvH9jsYni9dMAJw"
        }
        """;

    // An error authorization response, with the state of the example of JARM §2.1.1.
    private const string ErrorResponseJson = """
        {
          "iss": "https://accounts.example.com",
          "aud": "s6BhdRkqt3",
          "exp": 1311281970,
          "error": "access_denied",
          "error_description": "The user denied the request.",
          "error_uri": "https://accounts.example.com/errors/access_denied",
          "state": "S8NJ7uqk5fY4EjNvP_G_FtyJu6pUsvH9jsYni9dMAJw"
        }
        """;

    // The payload of the example of RFC 9101 §4: a request object.
    private const string RequestObjectJson = """
        {
          "iss": "s6BhdRkqt3",
          "aud": "https://server.example.com",
          "response_type": "code id_token",
          "client_id": "s6BhdRkqt3",
          "redirect_uri": "https://client.example.org/cb",
          "scope": "openid",
          "state": "af0ifjsldkj",
          "nonce": "n-0S6_WzA2Mj",
          "max_age": 86400
        }
        """;

    /// <summary>
    /// Creates the <see cref="DecodedJwt"/> of a token whose payload is the given JSON.
    /// </summary>
    /// <param name="payloadJson">The JSON of the payload.</param>
    /// <returns>The decoded token.</returns>
    private static DecodedJwt Decode(string payloadJson)
    {
        using var provider = ValidationContexts.CreateProvider();
        var requirement = new RequiredClaimRequirement(AuthorizationParameterNames.Code);
        return ValidationContexts
            .Create(provider, requirement, """{"alg":"HS256"}""", payloadJson)
            .DecodedJwt;
    }

    #region GetAuthorizationParameter Tests

    [Fact]
    public void GetAuthorizationParameter_WhenTheClaimIsAString_ReadsIt()
    {
        var decodedJwt = Decode("""{"access_token":"2YotnFZFEjr1zCsicMWpAA"}""");

        var value = decodedJwt.GetAuthorizationParameter("access_token");

        Assert.Equal("2YotnFZFEjr1zCsicMWpAA", value);
    }

    [Fact]
    public void GetAuthorizationParameter_WhenTheClaimIsAbsent_ReturnsNull()
    {
        var decodedJwt = Decode(CodeResponseJson);

        var value = decodedJwt.GetAuthorizationParameter("access_token");

        Assert.Null(value);
    }

    [Theory]
    [InlineData("""{"expires_in":3600}""")]
    [InlineData("""{"expires_in":null}""")]
    [InlineData("""{"expires_in":["3600"]}""")]
    public void GetAuthorizationParameter_WhenTheClaimIsNotAString_ThrowsInvalidOperationException(
        string payloadJson
    )
    {
        var decodedJwt = Decode(payloadJson);

        var exception = Assert.Throws<InvalidOperationException>(() =>
            decodedJwt.GetAuthorizationParameter("expires_in")
        );

        Assert.Equal("The 'expires_in' claim is not a JSON string.", exception.Message);
    }

    [Fact]
    public void GetAuthorizationParameter_WhenTheNameIsNull_ThrowsArgumentNullException()
    {
        var decodedJwt = Decode(CodeResponseJson);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            decodedJwt.GetAuthorizationParameter(null!)
        );

        Assert.Equal("parameterName", exception.ParamName);
    }

    [Fact]
    public void GetAuthorizationParameter_WhenTheNameIsEmpty_ThrowsArgumentException()
    {
        var decodedJwt = Decode(CodeResponseJson);

        var exception = Assert.Throws<ArgumentException>(() =>
            decodedJwt.GetAuthorizationParameter("")
        );

        Assert.Equal("parameterName", exception.ParamName);
    }

    [Fact]
    public void GetAuthorizationParameter_WhenTheTokenIsNull_ThrowsArgumentNullException()
    {
        DecodedJwt decodedJwt = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            decodedJwt.GetAuthorizationParameter("code")
        );

        Assert.Equal("decodedJwt", exception.ParamName);
    }

    #endregion

    #region GetResponseType Tests

    [Fact]
    public void GetResponseType_WhenTheRequestObjectHasOne_ReadsIt()
    {
        var decodedJwt = Decode(RequestObjectJson);

        var value = decodedJwt.GetResponseType();

        Assert.Equal("code id_token", value);
    }

    [Fact]
    public void GetResponseType_WhenTheClaimIsAnArray_ThrowsInvalidOperationException()
    {
        var decodedJwt = Decode("""{"response_type":["code"]}""");

        Assert.Throws<InvalidOperationException>(() => decodedJwt.GetResponseType());
    }

    #endregion

    #region GetRedirectUri Tests

    [Fact]
    public void GetRedirectUri_WhenTheRequestObjectHasOne_ReadsIt()
    {
        var decodedJwt = Decode(RequestObjectJson);

        var value = decodedJwt.GetRedirectUri();

        Assert.Equal("https://client.example.org/cb", value);
    }

    [Fact]
    public void GetRedirectUri_WhenTheClaimIsAbsent_ReturnsNull()
    {
        var decodedJwt = Decode(CodeResponseJson);

        var value = decodedJwt.GetRedirectUri();

        Assert.Null(value);
    }

    #endregion

    #region GetCode Tests

    [Fact]
    public void GetCode_WhenTheResponseHasOne_ReadsIt()
    {
        var decodedJwt = Decode(CodeResponseJson);

        var value = decodedJwt.GetCode();

        Assert.Equal("PyyFaux2o7Q0YfXBU32jhw.5FXSQpvr8akv9CeRDSd0QA", value);
    }

    [Fact]
    public void GetCode_WhenTheResponseIsAnError_ReturnsNull()
    {
        var decodedJwt = Decode(ErrorResponseJson);

        var value = decodedJwt.GetCode();

        Assert.Null(value);
    }

    [Fact]
    public void GetCode_WhenTheClaimIsANumber_ThrowsInvalidOperationException()
    {
        var decodedJwt = Decode("""{"code":42}""");

        Assert.Throws<InvalidOperationException>(() => decodedJwt.GetCode());
    }

    [Fact]
    public void GetCode_WhenTheTokenIsNull_ThrowsArgumentNullException()
    {
        DecodedJwt decodedJwt = null!;

        var exception = Assert.Throws<ArgumentNullException>(() => decodedJwt.GetCode());

        Assert.Equal("decodedJwt", exception.ParamName);
    }

    #endregion

    #region GetState Tests

    [Fact]
    public void GetState_WhenTheResponseHasOne_ReadsIt()
    {
        var decodedJwt = Decode(CodeResponseJson);

        var value = decodedJwt.GetState();

        Assert.Equal("S8NJ7uqk5fY4EjNvP_G_FtyJu6pUsvH9jsYni9dMAJw", value);
    }

    [Fact]
    public void GetState_WhenTheRequestObjectHasOne_ReadsIt()
    {
        var decodedJwt = Decode(RequestObjectJson);

        var value = decodedJwt.GetState();

        Assert.Equal("af0ifjsldkj", value);
    }

    [Fact]
    public void GetState_WhenTheClaimIsAbsent_ReturnsNull()
    {
        var decodedJwt = Decode("""{"code":"abc"}""");

        var value = decodedJwt.GetState();

        Assert.Null(value);
    }

    [Fact]
    public void GetState_WhenTheClaimIsAnObject_ThrowsInvalidOperationException()
    {
        var decodedJwt = Decode("""{"state":{}}""");

        Assert.Throws<InvalidOperationException>(() => decodedJwt.GetState());
    }

    #endregion

    #region GetError Tests

    [Fact]
    public void GetError_WhenTheResponseIsAnError_ReadsIt()
    {
        var decodedJwt = Decode(ErrorResponseJson);

        var value = decodedJwt.GetError();

        Assert.Equal("access_denied", value);
    }

    [Fact]
    public void GetError_WhenTheResponseHasACode_ReturnsNull()
    {
        var decodedJwt = Decode(CodeResponseJson);

        var value = decodedJwt.GetError();

        Assert.Null(value);
    }

    #endregion

    #region GetErrorDescription Tests

    [Fact]
    public void GetErrorDescription_WhenTheResponseHasOne_ReadsIt()
    {
        var decodedJwt = Decode(ErrorResponseJson);

        var value = decodedJwt.GetErrorDescription();

        Assert.Equal("The user denied the request.", value);
    }

    #endregion

    #region GetErrorUri Tests

    [Fact]
    public void GetErrorUri_WhenTheResponseHasOne_ReadsIt()
    {
        var decodedJwt = Decode(ErrorResponseJson);

        var value = decodedJwt.GetErrorUri();

        Assert.Equal("https://accounts.example.com/errors/access_denied", value);
    }

    #endregion
}
