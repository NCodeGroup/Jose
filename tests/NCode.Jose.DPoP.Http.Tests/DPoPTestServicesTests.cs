// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;

namespace NCode.Jose.DPoP.Http.Tests;

/// <summary>
/// Provides unit tests for the <see cref="DPoPTestServices"/> class.
/// </summary>
public class DPoPTestServicesTests
{
    #region ValidateProof Tests

    [Fact]
    public async Task ValidateProof_WhenTheCredentialsSignAProof_ReturnsItAndReadsItsClaims()
    {
        await using var services = DPoPTestServices.CreateProvider();
        var proofService = services.GetRequiredService<IDPoPProofService>();
        var credentials = DPoPTestServices.CreateCredentials(services);

        var proof = await proofService.CreateProofAsync(
            new DPoPProofCreationParameters
            {
                SigningCredentials = credentials,
                HttpMethod = "GET",
                HttpUri = "https://api.example/orders",
                Nonce = "n-1",
            },
            CancellationToken.None
        );

        var validated = DPoPTestServices.ValidateProof(
            services,
            proof,
            "GET",
            "https://api.example/orders"
        );
        Assert.Equal("n-1", validated.Nonce);
        Assert.Equal("GET", DPoPTestServices.ReadPayload(proof).GetProperty("htm").GetString());
    }

    #endregion
}
