// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.Metrics;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Jose.Discovery.Telemetry;
using NCode.Jose.Discovery.Transport;
using NCode.Secrets;

namespace NCode.Jose.Discovery.Tests;

/// <summary>
/// Provides tests for <see cref="DefaultRegistration"/> through the real composition.
/// </summary>
public class DefaultRegistrationTests
{
    #region AddDiscoveryLibrary Tests

    [Fact]
    public async Task AddDiscoveryLibrary_WhenCalled_RegistersOneDiscoveryMetrics()
    {
        await using var host = new DiscoveryTestHost();

        var first = host.Services.GetRequiredService<DiscoveryMetrics>();
        var second = host.Services.GetRequiredService<DiscoveryMetrics>();

        Assert.Same(first, second);
    }

    [Fact]
    public async Task AddDiscoveryLibrary_WhenTheHostAddsNoMetrics_RegistersTheMeterFactory()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddDiscoveryLibrary();
        await using var provider = services.BuildServiceProvider();

        var meterFactory = provider.GetService<IMeterFactory>();

        Assert.NotNull(meterFactory);
    }

    [Fact]
    public async Task AddDiscoveryLibrary_WhenTheFirstAnswerIsATransientFailure_TheClientRetries()
    {
        await using var host = new DiscoveryTestHost();
        host.Stub.Enqueue(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        host.Stub.Enqueue(StubHttpMessageHandler.Json("""{"keys":[]}"""));

        var keys = await host.Source.GetKeysAsync(null, CancellationToken.None);

        Assert.Empty(keys);
        Assert.Equal(2, host.Stub.Requests.Count);
    }

    [Fact]
    public async Task AddDiscoveryLibrary_WhenTheRetryAttemptsAreTooMany_TheStartFails()
    {
        await using var host = new DiscoveryTestHost(configureOptions: options =>
            options.MaxRetryAttempts = 11
        );

        var exception = Assert.Throws<OptionsValidationException>(host.StartupValidator.Validate);

        Assert.Contains(nameof(DiscoveryOptions.MaxRetryAttempts), exception.Message);
    }

    [Fact]
    public async Task AddDiscoveryLibrary_WhenTheHostIsLoopback_RefusesTheAddress()
    {
        await using var host = new DiscoveryTestHost("https://127.0.0.1/jwks", useStub: false);

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await host.Source.GetKeysAsync(null, CancellationToken.None)
        );

        Assert.Equal(DiscoveryFailureCodes.AddressRefused, exception.FailureCode);
    }

    [Fact]
    public async Task AddDiscoveryLibrary_WhenTheHostIsLinkLocalAndPrivateIsAllowed_RefusesTheAddress()
    {
        await using var host = new DiscoveryTestHost(
            "https://169.254.169.254/jwks",
            allowPrivateNetwork: true,
            useStub: false
        );

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await host.Source.GetKeysAsync(null, CancellationToken.None)
        );

        Assert.Equal(DiscoveryFailureCodes.AddressRefused, exception.FailureCode);
    }

    [Fact]
    public async Task AddDiscoveryLibrary_WhenTheStatusListClientMeetsLoopback_RefusesTheAddress()
    {
        await using var host = new DiscoveryTestHost(useStub: false);
        var fetcher = host.Services.GetRequiredService<DocumentFetcher>();
        string[] mediaTypes = ["application/statuslist+jwt"];
        var request = new DocumentRequest(
            new Uri("https://127.0.0.1/statuslists/1"),
            false,
            mediaTypes,
            null
        )
        {
            ClientName = DiscoveryHttpClientNames.StatusList,
        };

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await fetcher.FetchContentAsync(request, CancellationToken.None)
        );

        Assert.Equal(DiscoveryFailureCodes.AddressRefused, exception.FailureCode);
    }

    #endregion
}
