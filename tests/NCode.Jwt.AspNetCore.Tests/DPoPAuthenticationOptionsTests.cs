// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.AspNetCore.Authentication;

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

    #region Events Property Tests

    [Fact]
    public void Events_WhenCreated_IsADPoPAuthenticationEvents()
    {
        var options = new DPoPAuthenticationOptions();

        Assert.IsType<DPoPAuthenticationEvents>(options.Events);
    }

    [Fact]
    public void Events_WhenSet_IsTheBaseTypesEvents()
    {
        var options = new DPoPAuthenticationOptions();
        var events = new DPoPAuthenticationEvents();

        options.Events = events;

        Assert.Same(events, ((AuthenticationSchemeOptions)options).Events);
    }

    [Fact]
    public void Events_WhenTheBaseTypesEventsAreAnotherType_Throws()
    {
        var options = new DPoPAuthenticationOptions();
        ((AuthenticationSchemeOptions)options).Events = new object();

        var exception = Assert.Throws<InvalidOperationException>(() => options.Events);

        Assert.Equal(
            "The events of a DPoP authentication scheme are a DPoPAuthenticationEvents.",
            exception.Message
        );
    }

    #endregion

    #region ProofAlgorithms Property Tests

    [Fact]
    public void ProofAlgorithms_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        List<string> algorithms = ["ES256"];
        var options = new DPoPAuthenticationOptions { ProofAlgorithms = algorithms };

        algorithms.Add("PS256");

        Assert.NotNull(options.ProofAlgorithms);
        Assert.Equal("ES256", Assert.Single(options.ProofAlgorithms));
    }

    #endregion
}
