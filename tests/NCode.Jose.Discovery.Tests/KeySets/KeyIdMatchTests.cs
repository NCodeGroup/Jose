// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Discovery.KeySets;
using NCode.Secrets;

namespace NCode.Jose.Discovery.Tests.KeySets;

/// <summary>
/// Provides unit tests for the <see cref="KeyIdMatch"/> class.
/// </summary>
public class KeyIdMatchTests : IAsyncLifetime
{
    /// <summary>
    /// Gets the services that create the keys.
    /// </summary>
    private ServiceProvider Services { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="KeyIdMatchTests"/> class over new services.
    /// </summary>
    public KeyIdMatchTests()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSecretsLibrary().AddJoseLibrary();
        Services = services.BuildServiceProvider();
    }

    /// <inheritdoc />
    public Task InitializeAsync() => Task.CompletedTask;

    /// <inheritdoc />
    public async Task DisposeAsync()
    {
        await Services.DisposeAsync();
    }

    #region IsMatch Tests

    [Fact]
    public void IsMatch_WhenTheKidIsTheSame_ReturnsTrue()
    {
        var key = DiscoveryTestKeys.CreateSigningKey(Services, "key-1");

        var matches = KeyIdMatch.IsMatch(key, "key-1");

        Assert.True(matches);
    }

    [Fact]
    public void IsMatch_WhenTheKidDiffersOnlyInCase_ReturnsFalse()
    {
        var key = DiscoveryTestKeys.CreateSigningKey(Services, "key-1");

        var matches = KeyIdMatch.IsMatch(key, "KEY-1");

        Assert.False(matches);
    }

    #endregion

    #region AnyMatch Tests

    [Fact]
    public void AnyMatch_WhenAKeyHasTheKid_ReturnsTrue()
    {
        var first = DiscoveryTestKeys.CreateSigningKey(Services, "key-1");
        var second = DiscoveryTestKeys.CreateSigningKey(Services, "key-2");

        var matches = KeyIdMatch.AnyMatch([first, second], "key-2");

        Assert.True(matches);
    }

    [Fact]
    public void AnyMatch_WhenNoKeyHasTheKid_ReturnsFalse()
    {
        var key = DiscoveryTestKeys.CreateSigningKey(Services, "key-1");

        var matches = KeyIdMatch.AnyMatch([key], "key-2");

        Assert.False(matches);
    }

    #endregion
}
