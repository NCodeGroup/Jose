// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jwt.AspNetCore.Tests;

public class DPoPAuthenticationOptionsTests
{
    #region Constructor Tests

    [Fact]
    public void Constructor_WhenCreated_StatesNoProofAlgorithms()
    {
        var options = new DPoPAuthenticationOptions();

        Assert.Null(options.ProofAlgorithms);
    }

    [Fact]
    public void Constructor_WhenCreated_HasAProofLifetimeOfFiveMinutes()
    {
        var options = new DPoPAuthenticationOptions();

        Assert.Equal(TimeSpan.FromMinutes(5), options.ProofLifetime);
    }

    [Fact]
    public void Constructor_WhenCreated_DoesNotRequireANonce()
    {
        var options = new DPoPAuthenticationOptions();

        Assert.False(options.RequireNonce);
    }

    [Fact]
    public void Constructor_WhenCreated_DoesNotSaveTheToken()
    {
        var options = new DPoPAuthenticationOptions();

        Assert.False(options.SaveToken);
    }

    [Fact]
    public void Constructor_WhenCreated_HasValidationParameters()
    {
        var options = new DPoPAuthenticationOptions();

        Assert.NotNull(options.ValidationParameters);
    }

    #endregion
}
