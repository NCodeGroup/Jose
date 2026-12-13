// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets;

namespace NCode.Jose.Discovery.Tests;

/// <summary>
/// Provides unit tests for the <see cref="DiscoveryTestKeys"/> class.
/// </summary>
public class DiscoveryTestKeysTests
{
    #region CreateKeySet Tests

    [Fact]
    public async Task CreateKeySet_WhenGivenASigningKey_WritesItsPublicHalfWithItsKid()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        await using var services = serviceCollection.BuildServiceProvider();
        var key = DiscoveryTestKeys.CreateSigningKey(services, "key-1");

        var json = DiscoveryTestKeys.CreateKeySet(services, key);

        var root = JsonElement.Parse(json);
        var member = Assert.Single(root.GetProperty("keys").EnumerateArray());
        Assert.Equal("EC", member.GetProperty("kty").GetString());
        Assert.Equal("key-1", member.GetProperty("kid").GetString());
        Assert.Equal("ES256", member.GetProperty("alg").GetString());
        Assert.False(member.TryGetProperty("d", out _));
    }

    #endregion
}
