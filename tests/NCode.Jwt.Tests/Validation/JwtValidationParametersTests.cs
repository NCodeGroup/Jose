// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using NCode.Jwt.Validation;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Validation;

// The parameters copy each collection when it is set (ADR-1686).
public sealed class JwtValidationParametersTests
{
    #region ValidSignatureAlgorithms Property Tests

    [Fact]
    public void ValidSignatureAlgorithms_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        List<string> algorithms = ["ES256"];
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = algorithms };

        algorithms.Add("HS256");

        Assert.NotNull(parameters.ValidSignatureAlgorithms);
        Assert.Equal("ES256", Assert.Single(parameters.ValidSignatureAlgorithms));
    }

    #endregion

    #region EncryptionAlgorithms Property Tests

    [Fact]
    public void EncryptionAlgorithms_WhenTheCallersListChanges_KeepTheListItWasGiven()
    {
        List<string> algorithms = ["A256KW"];
        var parameters = new JwtValidationParameters
        {
            ValidKeyManagementAlgorithms = algorithms,
            ValidContentEncryptionAlgorithms = algorithms,
            ValidCompressionAlgorithms = algorithms,
        };

        algorithms.Add("dir");

        Assert.Equal(["A256KW"], parameters.ValidKeyManagementAlgorithms);
        Assert.Equal(["A256KW"], parameters.ValidContentEncryptionAlgorithms);
        Assert.Equal(["A256KW"], parameters.ValidCompressionAlgorithms);
    }

    #endregion

    #region Keys Property Tests

    [Fact]
    public void Keys_WhenSet_HoldImmutableArrays()
    {
        var parameters = new JwtValidationParameters { ValidationKeys = [], DecryptionKeys = [] };

        Assert.IsType<ImmutableArray<SecretKey>>(parameters.ValidationKeys);
        Assert.IsType<ImmutableArray<SecretKey>>(parameters.DecryptionKeys);
    }

    #endregion
}
