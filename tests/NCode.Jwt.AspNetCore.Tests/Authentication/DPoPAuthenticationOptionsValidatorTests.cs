// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jwt.AspNetCore.Authentication;
using NCode.Jwt.Validation;
using NCode.Secrets;

namespace NCode.Jwt.AspNetCore.Tests.Authentication;

public class DPoPAuthenticationOptionsValidatorTests : IAsyncLifetime
{
    private static DPoPAuthenticationOptions CreateStatedOptions()
    {
        var options = new DPoPAuthenticationOptions();
        options.ValidationParameters.ValidSignatureAlgorithms = ["HS256"];
        options.ValidationParameters.ValidateIssuer("https://issuer.example");
        options.ValidationParameters.ValidateAudience("https://api.example");
        options.ValidationParameters.ValidateTokenLifeTime();
        options.ProofAlgorithms = ["ES256", "PS256"];
        return options;
    }

    /// <summary>
    /// Creates the services that register the JOSE library's algorithms, which the validator reads.
    /// </summary>
    /// <returns>The service provider.</returns>
    private static ServiceProvider CreateServices()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSecretsLibrary().AddJoseLibrary();
        return services.BuildServiceProvider();
    }

    /// <summary>
    /// Gets the services that register the JOSE library's algorithms.
    /// </summary>
    private ServiceProvider Services { get; } = CreateServices();

    /// <inheritdoc />
    public Task InitializeAsync() => Task.CompletedTask;

    /// <inheritdoc />
    public async Task DisposeAsync() => await Services.DisposeAsync();

    /// <summary>
    /// Creates the validator under test, over the registered algorithms.
    /// </summary>
    /// <returns>The validator.</returns>
    private DPoPAuthenticationOptionsValidator CreateValidator() =>
        new(Services.GetRequiredService<IAlgorithmCollectionProvider>());

    /// <summary>
    /// Lists the codes of the registered signature algorithms that accept only asymmetric keys, ordered ordinally,
    /// separated by commas and enclosed in brackets, as a failure names them.
    /// </summary>
    /// <returns>The list.</returns>
    private string ListAsymmetricSignatureAlgorithms()
    {
        var algorithms = Services.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        var codes = algorithms
            .Where(algorithm =>
                algorithm.Type == AlgorithmType.DigitalSignature
                && algorithms.TryGetAsymmetricSignatureAlgorithm(algorithm.Code, out _)
            )
            .Select(static algorithm => algorithm.Code)
            .Order(StringComparer.Ordinal);
        return $"[{string.Join(", ", codes)}]";
    }

    #region Validate Tests

    [Fact]
    public void Validate_WhenTheOptionsAreStated_Succeeds()
    {
        var options = CreateStatedOptions();

        var result = CreateValidator().Validate("DPoP", options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_WhenNothingIsStated_FailsForEachMissingPart()
    {
        var options = new DPoPAuthenticationOptions();

        var result = CreateValidator().Validate("DPoP", options);

        Assert.True(result.Failed);
        Assert.Equal(5, result.Failures.Count());
        Assert.All(result.Failures, failure =>
            Assert.StartsWith("The DPoP authentication scheme 'DPoP' states no ", failure)
        );
    }

    [Fact]
    public void Validate_WhenNoProofAlgorithms_FailsNamingThem()
    {
        var options = CreateStatedOptions();
        options.ProofAlgorithms = [];

        var result = CreateValidator().Validate("DPoP", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ProofAlgorithms", failure);
    }

    [Theory]
    [InlineData("")]
    [InlineData("ES256 PS256")]
    [InlineData("ES\"256")]
    [InlineData("ES\\256")]
    [InlineData("ES\t256")]
    [InlineData("ES256\u00e9")]
    public void Validate_WhenAProofAlgorithmIsNotFitForAQuotedValue_FailsNamingThem(
        string algorithm
    )
    {
        var options = CreateStatedOptions();
        options.ProofAlgorithms = [algorithm, "ES256"];

        var result = CreateValidator().Validate("DPoP", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ProofAlgorithms", failure);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(3601)]
    public void Validate_WhenTheProofLifetimeIsOutOfRange_FailsNamingIt(int seconds)
    {
        var options = CreateStatedOptions();
        options.ProofLifetime = TimeSpan.FromSeconds(seconds);

        var result = CreateValidator().Validate("DPoP", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ProofLifetime", failure);
    }

    [Fact]
    public void Validate_WhenTheProofLifetimeIsOneHour_Succeeds()
    {
        var options = CreateStatedOptions();
        options.ProofLifetime = TimeSpan.FromHours(1);

        var result = CreateValidator().Validate("DPoP", options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_WhenNoIssuer_FailsNamingIt()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.RemoveAll(r =>
            r is ClaimValueRequirement { ClaimName: "iss" }
        );

        var result = CreateValidator().Validate("DPoP", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ValidateIssuer", failure);
    }

    [Fact]
    public void Validate_WhenASignatureAlgorithmIsNotRegistered_FailsNamingTheDPoPScheme()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.ValidSignatureAlgorithms = ["HS265"];

        var result = CreateValidator().Validate("DPoP", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.StartsWith(
            "The DPoP authentication scheme 'DPoP' states the signature algorithm 'HS265', which is not registered: set ValidationParameters.ValidSignatureAlgorithms to registered signature algorithms, which are [",
            failure,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void Validate_WhenTheMaxAgeIsNegative_FailsNamingTheDPoPScheme()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.Add(
            new AuthenticationTimeRequirement(TimeSpan.FromTicks(-1), TimeSpan.Zero)
        );

        var result = CreateValidator().Validate("DPoP", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.StartsWith(
            "The DPoP authentication scheme 'DPoP' states an AuthenticationTimeRequirement whose MaxAge is ",
            failure,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(AlgorithmCodes.DigitalSignature.HmacSha256)]
    [InlineData(AlgorithmCodes.DigitalSignature.None)]
    [InlineData(AlgorithmCodes.DigitalSignature.EcdsaSecp256k1Sha256)]
    [InlineData(AlgorithmCodes.KeyManagement.RsaOaep)]
    public void Validate_WhenAProofAlgorithmIsNotARegisteredAsymmetricSignatureAlgorithm_FailsNamingIt(
        string algorithm
    )
    {
        var options = CreateStatedOptions();
        options.ProofAlgorithms = [AlgorithmCodes.DigitalSignature.EcdsaSha256, algorithm];

        var result = CreateValidator().Validate("DPoP", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Equal(
            $"The DPoP authentication scheme 'DPoP' states the proof algorithm '{algorithm}', which is not a registered asymmetric signature algorithm: set ProofAlgorithms to registered asymmetric signature algorithms, which are {ListAsymmetricSignatureAlgorithms()}.",
            failure
        );
    }

    [Fact]
    public void Validate_WhenTwoProofAlgorithmsAreNotRegistered_FailsNamingEach()
    {
        var options = CreateStatedOptions();
        options.ProofAlgorithms =
        [
            AlgorithmCodes.DigitalSignature.HmacSha256,
            AlgorithmCodes.DigitalSignature.EcdsaSha256,
            AlgorithmCodes.DigitalSignature.HmacSha512,
        ];

        var result = CreateValidator().Validate("DPoP", options);

        Assert.NotNull(result.Failures);
        Assert.Collection(
            result.Failures,
            failure => Assert.Contains("'HS256'", failure, StringComparison.Ordinal),
            failure => Assert.Contains("'HS512'", failure, StringComparison.Ordinal)
        );
    }

    [Fact]
    public void Validate_WhenAProofAlgorithmIsNotRegistered_ListsOnlyTheAlgorithmsAProofCanBeSignedWith()
    {
        var options = CreateStatedOptions();
        options.ProofAlgorithms = [AlgorithmCodes.DigitalSignature.HmacSha256];

        var result = CreateValidator().Validate("DPoP", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        const string listStart = "which are [";
        var start = failure.IndexOf(listStart, StringComparison.Ordinal) + listStart.Length;
        var end = failure.LastIndexOf(']');
        var listed = failure[start..end].Split(", ");
        Assert.Contains(AlgorithmCodes.DigitalSignature.EcdsaSha256, listed);
        Assert.Contains(AlgorithmCodes.DigitalSignature.RsaSsaPssSha256, listed);
        Assert.DoesNotContain(AlgorithmCodes.DigitalSignature.HmacSha256, listed);
        Assert.DoesNotContain(AlgorithmCodes.DigitalSignature.None, listed);
        Assert.Equal(listed.Order(StringComparer.Ordinal), listed);
    }

    #endregion
}
