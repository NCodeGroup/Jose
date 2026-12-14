// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.StatusLists;
using NCode.Jwt.Encoding;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Encoding;

/// <summary>
/// Provides unit tests for the <see cref="DefaultJwtEncoder"/> class.
/// </summary>
public class DefaultJwtEncoderTests : IAsyncLifetime
{
    private const string ListUri = "https://issuer.example/statuslists/1";

    private ServiceProvider ServiceProvider { get; }
    private IJwtEncoder Encoder { get; }
    private JoseSigningCredentials SigningCredentials { get; }

    public DefaultJwtEncoderTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();

        Encoder = ServiceProvider.GetRequiredService<IJwtEncoder>();

        var secretKeyFactory = ServiceProvider.GetRequiredService<ISecretKeyFactory>();
        var keyBytes = RandomNumberGenerator.GetBytes(32);
        var signingKey = secretKeyFactory.CreateSymmetric(
            new KeyMetadata { KeyId = "test" },
            keyBytes
        );

        var algorithmProvider = ServiceProvider.GetRequiredService<IAlgorithmCollectionProvider>();
        if (!algorithmProvider.Collection.TryGetSignatureAlgorithm("HS256", out var hs256))
            throw new InvalidOperationException("HS256 signature algorithm not found.");

        SigningCredentials = new JoseSigningCredentials(signingKey, hs256);
    }

    /// <inheritdoc />
    public Task InitializeAsync() => Task.CompletedTask;

    /// <inheritdoc />
    public async Task DisposeAsync()
    {
        await ServiceProvider.DisposeAsync();
    }

    /// <summary>
    /// Encodes a token with the given parameters and reads its payload.
    /// </summary>
    /// <param name="parameters">The encoding parameters.</param>
    /// <param name="cancellationToken">A token that cancels the encoding.</param>
    /// <returns>The payload of the token.</returns>
    private async ValueTask<JsonElement> EncodePayloadAsync(
        JwtEncodingParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var token = await Encoder.EncodeAsync(parameters, cancellationToken);
        var payloadBytes = BinaryTextEncoding.DecodeToArray(
            token.Split('.')[1],
            BinaryTextFormat.Base64UrlStrict
        );
        return JsonElement.Parse(payloadBytes);
    }

    #region StatusListReference Tests

    [Fact]
    public async Task EncodeAsync_WhenAStatusListReferenceIsSet_WritesTheStatusClaim()
    {
        var parameters = new JwtEncodingParameters
        {
            SigningCredentials = SigningCredentials,
            StatusListReference = new StatusListReference(7, ListUri),
        };

        var payload = await EncodePayloadAsync(parameters, CancellationToken.None);

        Assert.True(payload.TryGetProperty("status", out var status));
        Assert.Equal(
            """{"status_list":{"idx":7,"uri":"https://issuer.example/statuslists/1"}}""",
            status.GetRawText()
        );
    }

    [Fact]
    public async Task EncodeAsync_WhenAStatusClaimIsAlsoExtra_TheReferenceWins()
    {
        var parameters = new JwtEncodingParameters
        {
            SigningCredentials = SigningCredentials,
            ExtraPayloadClaims = new Dictionary<string, object> { ["status"] = "active" },
            StatusListReference = new StatusListReference(7, ListUri),
        };

        var payload = await EncodePayloadAsync(parameters, CancellationToken.None);

        Assert.True(payload.TryGetProperty("status", out var status));
        Assert.Equal(JsonValueKind.Object, status.ValueKind);
    }

    [Fact]
    public async Task EncodeAsync_WhenNoStatusListReferenceIsSet_WritesNoStatusClaim()
    {
        var parameters = new JwtEncodingParameters { SigningCredentials = SigningCredentials };

        var payload = await EncodePayloadAsync(parameters, CancellationToken.None);

        Assert.False(payload.TryGetProperty("status", out _));
    }

    #endregion
}
