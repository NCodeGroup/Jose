// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Tests.Profiles;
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

    #region ValidKeyManagementAlgorithms Property Tests

    [Fact]
    public void ValidKeyManagementAlgorithms_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        List<string> algorithms = ["A256KW"];
        var parameters = new JwtValidationParameters { ValidKeyManagementAlgorithms = algorithms };

        algorithms.Add("dir");

        Assert.Equal(["A256KW"], parameters.ValidKeyManagementAlgorithms);
    }

    #endregion

    #region ValidContentEncryptionAlgorithms Property Tests

    [Fact]
    public void ValidContentEncryptionAlgorithms_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        List<string> algorithms = ["A256GCM"];
        var parameters = new JwtValidationParameters
        {
            ValidContentEncryptionAlgorithms = algorithms,
        };

        algorithms.Add("A128GCM");

        Assert.Equal(["A256GCM"], parameters.ValidContentEncryptionAlgorithms);
    }

    #endregion

    #region ValidCompressionAlgorithms Property Tests

    [Fact]
    public void ValidCompressionAlgorithms_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        List<string> algorithms = ["DEF"];
        var parameters = new JwtValidationParameters { ValidCompressionAlgorithms = algorithms };

        algorithms.Add("other");

        Assert.Equal(["DEF"], parameters.ValidCompressionAlgorithms);
    }

    #endregion

    #region ValidationKeys Property Tests

    [Fact]
    public async Task ValidationKeys_WhenTheCallersListChanges_KeepsTheKeysItWasGiven()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = ProfileTestKeys.CreateSigningKey(provider);
        List<SecretKey> keys = [key];
        var parameters = new JwtValidationParameters { ValidationKeys = keys };

        keys.Add(ProfileTestKeys.CreateEncryptionKey(provider));

        Assert.NotNull(parameters.ValidationKeys);
        Assert.Same(key, Assert.Single(parameters.ValidationKeys));
    }

    #endregion

    #region DecryptionKeys Property Tests

    [Fact]
    public async Task DecryptionKeys_WhenTheCallersListChanges_KeepsTheKeysItWasGiven()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = ProfileTestKeys.CreateEncryptionKey(provider);
        List<SecretKey> keys = [key];
        var parameters = new JwtValidationParameters { DecryptionKeys = keys };

        keys.Add(ProfileTestKeys.CreateSigningKey(provider));

        Assert.NotNull(parameters.DecryptionKeys);
        Assert.Same(key, Assert.Single(parameters.DecryptionKeys));
    }

    #endregion
}
