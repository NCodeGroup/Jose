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
using NCode.Jwt.Issuance;
using NCode.Jwt.Tests.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Issuance;

/// <summary>
/// Provides unit tests for the <see cref="DefaultJwtIssuer"/> class.
/// </summary>
public class DefaultJwtIssuerTests : IAsyncLifetime
{
    /// <summary>
    /// The URI of the status list the tests' tokens reference.
    /// </summary>
    private const string ListUri = "https://issuer.example/statuslists/1";

    /// <summary>
    /// Gets the service provider that the test owns and disposes.
    /// </summary>
    private ServiceProvider ServiceProvider { get; }

    /// <summary>
    /// Gets the JWT issuer under test.
    /// </summary>
    private IJwtIssuer JwtIssuer { get; }

    /// <summary>
    /// Gets the HS256 credentials the tests sign with.
    /// </summary>
    private JoseSigningCredentials SigningCredentials { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="DefaultJwtIssuerTests"/> class with a service provider and signing
    /// credentials.
    /// </summary>
    public DefaultJwtIssuerTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();

        JwtIssuer = ServiceProvider.GetRequiredService<IJwtIssuer>();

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
        JwtIssuanceParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var token = await JwtIssuer.IssueAsync(parameters, cancellationToken);
        var payloadBytes = BinaryTextEncoding.DecodeToArray(
            token.Split('.')[1],
            BinaryTextFormat.Base64UrlStrict
        );
        return JsonElement.Parse(payloadBytes);
    }

    /// <summary>
    /// Encodes a token with the given parameters and reads its JOSE header.
    /// </summary>
    /// <param name="parameters">The encoding parameters.</param>
    /// <param name="cancellationToken">A token that cancels the encoding.</param>
    /// <returns>The header of the token.</returns>
    private async ValueTask<JsonElement> EncodeHeaderAsync(
        JwtIssuanceParameters parameters,
        CancellationToken cancellationToken
    )
    {
        var token = await JwtIssuer.IssueAsync(parameters, cancellationToken);
        var headerBytes = BinaryTextEncoding.DecodeToArray(
            token.Split('.')[0],
            BinaryTextFormat.Base64UrlStrict
        );
        return JsonElement.Parse(headerBytes);
    }

    #region DefaultTokenLifetime Tests

    [Fact]
    public async Task IssueAsync_WhenTheHostSetsTheDefaultTokenLifetime_WritesAnExpThatLongAfterTheIat()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection
            .AddSecretsLibrary()
            .AddJoseLibrary()
            .AddJwtLibrary(options => options.DefaultTokenLifetime = TimeSpan.FromMinutes(5));
        await using var serviceProvider = serviceCollection.BuildServiceProvider();
        var issuer = serviceProvider.GetRequiredService<IJwtIssuer>();
        var issuedAt = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var parameters = new JwtIssuanceParameters
        {
            SigningCredentials = SigningCredentials,
            IssuedAt = issuedAt,
        };

        var token = await issuer.IssueAsync(parameters, CancellationToken.None);

        var payloadBytes = BinaryTextEncoding.DecodeToArray(
            token.Split('.')[1],
            BinaryTextFormat.Base64UrlStrict
        );
        var payload = JsonElement.Parse(payloadBytes);
        Assert.Equal(
            issuedAt.AddMinutes(5).ToUnixTimeSeconds(),
            payload.GetProperty("exp").GetInt64()
        );
    }

    #endregion

    #region StatusListReference Tests

    [Fact]
    public async Task IssueAsync_WhenAStatusListReferenceIsSet_WritesTheStatusClaim()
    {
        var parameters = new JwtIssuanceParameters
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
    public async Task IssueAsync_WhenAStatusClaimIsAlsoExtra_TheReferenceWins()
    {
        var parameters = new JwtIssuanceParameters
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
    public async Task IssueAsync_WhenNoStatusListReferenceIsSet_WritesNoStatusClaim()
    {
        var parameters = new JwtIssuanceParameters { SigningCredentials = SigningCredentials };

        var payload = await EncodePayloadAsync(parameters, CancellationToken.None);

        Assert.False(payload.TryGetProperty("status", out _));
    }

    #endregion

    #region IncludeCertificateChain Tests

    [Fact]
    public async Task IssueAsync_WhenTheCertificateChainIsIncluded_WritesX5cLeafIntermediateRoot()
    {
        using var certificates = new X509ChainTestCertificates();
        var factory = ServiceProvider.GetRequiredService<ISecretKeyFactory>();
        var signingKey = certificates.CreateSigningKey(factory, certificates.Leaf);
        var algorithms = ServiceProvider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        if (
            !algorithms.TryGetSignatureAlgorithm(
                AlgorithmNames.DigitalSignature.EcdsaSha256,
                out var es256
            )
        )
            throw new InvalidOperationException("ES256 is not registered.");
        var parameters = new JwtIssuanceParameters
        {
            SigningCredentials = new JoseSigningCredentials(signingKey, es256),
            IncludeCertificateChain = true,
        };
        var expected = X509ChainTestCertificates.ToX5c(
            certificates.Leaf,
            certificates.Intermediate,
            certificates.Root
        );

        var header = await EncodeHeaderAsync(parameters, CancellationToken.None);

        string[] chain =
        [
            .. header
                .GetProperty(JoseClaimNames.Header.X5c)
                .EnumerateArray()
                .Select(x => x.GetString() ?? string.Empty),
        ];
        Assert.Equal(expected, chain);
    }

    [Fact]
    public async Task IssueAsync_WhenTheCertificateChainIsNotIncluded_WritesNoX5c()
    {
        var parameters = new JwtIssuanceParameters { SigningCredentials = SigningCredentials };

        var header = await EncodeHeaderAsync(parameters, CancellationToken.None);

        Assert.False(header.TryGetProperty(JoseClaimNames.Header.X5c, out _));
    }

    [Fact]
    public async Task IssueAsync_WhenTheCertificateChainIsIncludedAndTheKeyHasNoCertificate_Throws()
    {
        var parameters = new JwtIssuanceParameters
        {
            SigningCredentials = SigningCredentials,
            IncludeCertificateChain = true,
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await JwtIssuer.IssueAsync(parameters, CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task IssueAsync_WhenTheCertificateChainIsIncludedWithoutSigningCredentials_Throws()
    {
        var factory = ServiceProvider.GetRequiredService<ISecretKeyFactory>();
        var keyBytes = RandomNumberGenerator.GetBytes(32);
        var encryptionKey = factory.CreateSymmetric(new KeyMetadata { KeyId = "enc" }, keyBytes);
        var algorithms = ServiceProvider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        if (
            !algorithms.TryGetKeyManagementAlgorithm(
                AlgorithmNames.KeyManagement.Direct,
                out var direct
            )
        )
            throw new InvalidOperationException("dir is not registered.");
        if (
            !algorithms.TryGetAuthenticatedEncryptionAlgorithm(
                AlgorithmNames.AuthenticatedEncryption.Aes256Gcm,
                out var a256Gcm
            )
        )
            throw new InvalidOperationException("A256GCM is not registered.");
        var parameters = new JwtIssuanceParameters
        {
            EncryptionCredentials = new JoseEncryptionCredentials(encryptionKey, direct, a256Gcm),
            IncludeCertificateChain = true,
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await JwtIssuer.IssueAsync(parameters, CancellationToken.None)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.Contains("certificate chain", exception.Message, StringComparison.Ordinal);
    }

    #endregion
}
