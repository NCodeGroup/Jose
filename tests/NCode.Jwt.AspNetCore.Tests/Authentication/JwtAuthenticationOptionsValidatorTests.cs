// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jwt.AspNetCore.Authentication;
using NCode.Jwt.Validation;
using NCode.Secrets;

namespace NCode.Jwt.AspNetCore.Tests.Authentication;

public class JwtAuthenticationOptionsValidatorTests : IAsyncLifetime
{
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

    private static JwtAuthenticationOptions CreateStatedOptions()
    {
        var options = new JwtAuthenticationOptions();
        options.ValidationParameters.ValidSignatureAlgorithms = ["HS256"];
        options.ValidationParameters.ValidateIssuer("https://issuer.example");
        options.ValidationParameters.ValidateAudience("https://api.example");
        options.ValidationParameters.ValidateTokenLifeTime();
        return options;
    }

    /// <summary>
    /// Creates a requirement of the named type that carries a clock skew.
    /// </summary>
    /// <param name="requirementName">The name of the requirement's type.</param>
    /// <param name="clockSkew">The clock skew the requirement carries.</param>
    /// <returns>The requirement.</returns>
    private static IJwtValidationRequirement CreateRequirement(
        string requirementName,
        TimeSpan clockSkew
    ) =>
        requirementName switch
        {
            nameof(TokenLifetimeRequirement) => new TokenLifetimeRequirement(true, clockSkew),
            nameof(CertificateLifetimeRequirement) => new CertificateLifetimeRequirement(clockSkew),
            nameof(AuthenticationTimeRequirement) => new AuthenticationTimeRequirement(
                TimeSpan.FromMinutes(5),
                clockSkew
            ),
            _ => throw new ArgumentOutOfRangeException(
                nameof(requirementName),
                requirementName,
                null
            ),
        };

    /// <summary>
    /// Gets the services that register the JOSE library's algorithms.
    /// </summary>
    private ServiceProvider Services { get; } = CreateServices();

    /// <summary>
    /// Gets the registered algorithms.
    /// </summary>
    private IAlgorithmCollection Algorithms =>
        Services.GetRequiredService<IAlgorithmCollectionProvider>().Collection;

    /// <inheritdoc />
    public Task InitializeAsync() => Task.CompletedTask;

    /// <inheritdoc />
    public async Task DisposeAsync() => await Services.DisposeAsync();

    /// <summary>
    /// Creates the validator under test, over the registered algorithms.
    /// </summary>
    /// <returns>The validator.</returns>
    private JwtAuthenticationOptionsValidator CreateValidator() =>
        new(Services.GetRequiredService<IAlgorithmCollectionProvider>());

    /// <summary>
    /// Lists the codes of the registered algorithms of a type, ordered ordinally and separated by commas, as a failure
    /// names them.
    /// </summary>
    /// <param name="algorithmType">The type of the algorithms to list.</param>
    /// <returns>The codes.</returns>
    private string ListRegisteredAlgorithms(AlgorithmType algorithmType) =>
        string.Join(
            ", ",
            Algorithms
                .Where(algorithm => algorithm.Type == algorithmType)
                .Select(static algorithm => algorithm.Code)
                .Order(StringComparer.Ordinal)
        );

    #region Validate Tests

    [Fact]
    public void Validate_WhenThePolicyIsStated_Succeeds()
    {
        var options = CreateStatedOptions();

        var result = CreateValidator().Validate("Bearer", options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_WhenNothingIsStated_FailsForEachMissingPart()
    {
        var options = new JwtAuthenticationOptions();

        var result = CreateValidator().Validate("Bearer", options);

        Assert.True(result.Failed);
        Assert.Equal(4, result.Failures.Count());
        Assert.All(result.Failures, failure =>
            Assert.StartsWith("The JWT authentication scheme 'Bearer' states no ", failure)
        );
    }

    [Fact]
    public void Validate_WhenNoSignatureAlgorithms_FailsNamingThem()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.ValidSignatureAlgorithms = null;

        var result = CreateValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ValidSignatureAlgorithms", failure);
    }

    [Fact]
    public void Validate_WhenTheSignatureAlgorithmsAreEmpty_FailsNamingThem()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.ValidSignatureAlgorithms = [];

        var result = CreateValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ValidSignatureAlgorithms", failure);
    }

    [Fact]
    public void Validate_WhenNoTokenLifetime_FailsNamingIt()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.RemoveAll(r => r is TokenLifetimeRequirement);

        var result = CreateValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ValidateTokenLifeTime()", failure);
    }

    [Fact]
    public void Validate_WhenTheLifetimeDoesNotRequireAnExpirationTime_FailsNamingIt()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.RemoveAll(r => r is TokenLifetimeRequirement);
        options.ValidationParameters.ValidateTokenLifeTime(o => o.RequireExpirationTime = false);

        var result = CreateValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ValidateTokenLifeTime()", failure);
    }

    [Fact]
    public void Validate_WhenNoIssuer_FailsNamingIt()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.RemoveAll(r =>
            r is ClaimValueRequirement { ClaimName: "iss" }
        );

        var result = CreateValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ValidateIssuer", failure);
    }

    [Fact]
    public void Validate_WhenTheIssuerIsAHeaderClaim_FailsNamingIt()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.RemoveAll(r =>
            r is ClaimValueRequirement { ClaimName: "iss" }
        );
        options.ValidationParameters.ValidateClaim(
            "iss",
            usePayload: false,
            allowCollection: false,
            ["https://issuer.example"]
        );

        var result = CreateValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ValidateIssuer", failure);
    }

    [Fact]
    public void Validate_WhenNoAudience_FailsNamingIt()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.RemoveAll(r =>
            r is ClaimValueRequirement { ClaimName: "aud" }
        );

        var result = CreateValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ValidateAudience", failure);
    }

    [Fact]
    public void Validate_WhenTheClockSkewIsNegative_FailsNamingIt()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.ClockSkew = TimeSpan.FromTicks(-1);

        var result = CreateValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Equal(
            "The JWT authentication scheme 'Bearer' states a ClockSkew of -00:00:00.0000001: set ValidationParameters.ClockSkew to zero or more.",
            failure
        );
    }

    [Theory]
    [InlineData(nameof(TokenLifetimeRequirement))]
    [InlineData(nameof(CertificateLifetimeRequirement))]
    [InlineData(nameof(AuthenticationTimeRequirement))]
    public void Validate_WhenARequirementsClockSkewIsNegative_FailsNamingIt(string requirementName)
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.Add(
            CreateRequirement(requirementName, TimeSpan.FromTicks(-1))
        );

        var result = CreateValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Equal(
            $"The JWT authentication scheme 'Bearer' states a {requirementName} whose ClockSkew is -00:00:00.0000001: set its ClockSkew to zero or more.",
            failure
        );
    }

    [Fact]
    public void Validate_WhenEveryClockSkewIsZero_Succeeds()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.ClockSkew = TimeSpan.Zero;
        options.ValidationParameters.Requirements.Add(
            CreateRequirement(nameof(TokenLifetimeRequirement), TimeSpan.Zero)
        );
        options.ValidationParameters.Requirements.Add(
            CreateRequirement(nameof(CertificateLifetimeRequirement), TimeSpan.Zero)
        );
        options.ValidationParameters.Requirements.Add(
            CreateRequirement(nameof(AuthenticationTimeRequirement), TimeSpan.Zero)
        );

        var result = CreateValidator().Validate("Bearer", options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_WhenTheMaxAgeIsNegative_FailsNamingIt()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.Add(
            new AuthenticationTimeRequirement(TimeSpan.FromTicks(-1), TimeSpan.Zero)
        );

        var result = CreateValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Equal(
            "The JWT authentication scheme 'Bearer' states an AuthenticationTimeRequirement whose MaxAge is -00:00:00.0000001: set its MaxAge to zero or more.",
            failure
        );
    }

    [Theory]
    [InlineData(0L, "00:00:00")]
    [InlineData(-1L, "-00:00:00.0000001")]
    public void Validate_WhenTheMaxLifetimeIsNotPositive_FailsNamingIt(long ticks, string shown)
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.Add(
            new TokenLifetimeRequirement(true, TimeSpan.Zero)
            {
                MaxLifetime = TimeSpan.FromTicks(ticks),
            }
        );

        var result = CreateValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Equal(
            $"The JWT authentication scheme 'Bearer' states a TokenLifetimeRequirement whose MaxLifetime is {shown}: set it to more than zero, or leave it unset.",
            failure
        );
    }

    [Fact]
    public void Validate_WhenTheMaxAgeIsZeroAndTheMaxLifetimeIsPositive_Succeeds()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.Add(
            new AuthenticationTimeRequirement(TimeSpan.Zero, TimeSpan.Zero)
        );
        options.ValidationParameters.Requirements.Add(
            new TokenLifetimeRequirement(true, TimeSpan.Zero)
            {
                MaxLifetime = TimeSpan.FromTicks(1),
            }
        );

        var result = CreateValidator().Validate("Bearer", options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_WhenASignatureAlgorithmIsNotRegistered_FailsNamingIt()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.ValidSignatureAlgorithms = ["HS256", "HS265"];

        var result = CreateValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Equal(
            $"The JWT authentication scheme 'Bearer' states the signature algorithm 'HS265', which is not registered: set ValidationParameters.ValidSignatureAlgorithms to registered signature algorithms, which are [{ListRegisteredAlgorithms(AlgorithmType.DigitalSignature)}].",
            failure
        );
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Validate_WhenASignatureAlgorithmIsNullOrEmpty_FailsNamingTheList(string? algorithm)
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.ValidSignatureAlgorithms = ["HS256", algorithm!];

        var result = CreateValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Equal(
            "The JWT authentication scheme 'Bearer' states a null or empty signature algorithm in ValidationParameters.ValidSignatureAlgorithms: remove it.",
            failure
        );
    }

    [Fact]
    public void Validate_WhenTheSignatureAlgorithmIsNone_FailsNamingIt()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.ValidSignatureAlgorithms = ["none"];

        var result = CreateValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("the signature algorithm 'none', which is not registered", failure);
    }

    [Theory]
    [InlineData(
        nameof(JwtValidationParameters.ValidKeyManagementAlgorithms),
        "key management",
        AlgorithmType.KeyManagement
    )]
    [InlineData(
        nameof(JwtValidationParameters.ValidContentEncryptionAlgorithms),
        "content encryption",
        AlgorithmType.AuthenticatedEncryption
    )]
    [InlineData(
        nameof(JwtValidationParameters.ValidCompressionAlgorithms),
        "compression",
        AlgorithmType.Compression
    )]
    public void Validate_WhenAnEncryptionAlgorithmIsNotRegistered_FailsNamingIt(
        string listName,
        string algorithmKind,
        AlgorithmType algorithmType
    )
    {
        var options = CreateStatedOptions();
        switch (listName)
        {
            case nameof(JwtValidationParameters.ValidKeyManagementAlgorithms):
                options.ValidationParameters.ValidKeyManagementAlgorithms = ["RSA-OAEP-256", "XYZ"];
                break;
            case nameof(JwtValidationParameters.ValidContentEncryptionAlgorithms):
                options.ValidationParameters.ValidContentEncryptionAlgorithms = ["A256GCM", "XYZ"];
                break;
            default:
                options.ValidationParameters.ValidCompressionAlgorithms = ["DEF", "XYZ"];
                break;
        }

        var result = CreateValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Equal(
            $"The JWT authentication scheme 'Bearer' states the {algorithmKind} algorithm 'XYZ', which is not registered: set ValidationParameters.{listName} to registered {algorithmKind} algorithms, which are [{ListRegisteredAlgorithms(algorithmType)}].",
            failure
        );
    }

    [Theory]
    [InlineData(nameof(JwtValidationParameters.ValidKeyManagementAlgorithms), "key management")]
    [InlineData(
        nameof(JwtValidationParameters.ValidContentEncryptionAlgorithms),
        "content encryption"
    )]
    [InlineData(nameof(JwtValidationParameters.ValidCompressionAlgorithms), "compression")]
    public void Validate_WhenAnEncryptionAlgorithmIsNull_FailsNamingTheList(
        string listName,
        string algorithmKind
    )
    {
        var options = CreateStatedOptions();
        switch (listName)
        {
            case nameof(JwtValidationParameters.ValidKeyManagementAlgorithms):
                options.ValidationParameters.ValidKeyManagementAlgorithms = ["RSA-OAEP-256", null!];
                break;
            case nameof(JwtValidationParameters.ValidContentEncryptionAlgorithms):
                options.ValidationParameters.ValidContentEncryptionAlgorithms = ["A256GCM", null!];
                break;
            default:
                options.ValidationParameters.ValidCompressionAlgorithms = ["DEF", null!];
                break;
        }

        var result = CreateValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Equal(
            $"The JWT authentication scheme 'Bearer' states a null or empty {algorithmKind} algorithm in ValidationParameters.{listName}: remove it.",
            failure
        );
    }

    [Fact]
    public void Validate_WhenEveryAlgorithmIsRegistered_Succeeds()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.ValidKeyManagementAlgorithms = ["RSA-OAEP-256", "ECDH-ES"];
        options.ValidationParameters.ValidContentEncryptionAlgorithms = ["A256GCM"];
        options.ValidationParameters.ValidCompressionAlgorithms = ["DEF"];

        var result = CreateValidator().Validate("Bearer", options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_WhenARequirementTypeHasAClockSkew_ChecksIt()
    {
        var types = typeof(IJwtValidationRequirement)
            .Assembly.GetExportedTypes()
            .Where(type =>
                typeof(IJwtValidationRequirement).IsAssignableFrom(type)
                && type.GetProperty(nameof(TokenLifetimeRequirement.ClockSkew))?.PropertyType
                    == typeof(TimeSpan)
            )
            .Select(type => type.Name)
            .Order(StringComparer.Ordinal);

        // The validator names these three; a requirement type with a ClockSkew added later fails here until it does.
        Assert.Equal(
            [
                nameof(AuthenticationTimeRequirement),
                nameof(CertificateLifetimeRequirement),
                nameof(TokenLifetimeRequirement),
            ],
            types
        );
    }

    #endregion

    #region AddPolicyFailures Tests

    [Fact]
    public void AddPolicyFailures_WhenNothingIsStated_NamesTheSchemeKindInEachFailure()
    {
        var failures = new List<string>();

        JwtAuthenticationOptionsValidator.AddPolicyFailures(
            "DPoP",
            "Api",
            new JwtValidationParameters(),
            Algorithms,
            failures
        );

        Assert.Equal(4, failures.Count);
        Assert.All(failures, failure =>
            Assert.StartsWith("The DPoP authentication scheme 'Api' states no ", failure)
        );
    }

    #endregion

    #region FormatAlgorithmCodes Tests

    [Fact]
    public void FormatAlgorithmCodes_WhenTheCodesAreUnordered_ListsThemOrdinallyInBrackets()
    {
        List<string> codes =
        [
            AlgorithmCodes.DigitalSignature.RsaSsaPssSha256,
            AlgorithmCodes.DigitalSignature.EcdsaSha256,
        ];

        var list = JwtAuthenticationOptionsValidator.FormatAlgorithmCodes(codes);

        Assert.Equal("[ES256, PS256]", list);
    }

    [Fact]
    public void FormatAlgorithmCodes_WhenThereIsNoCode_ListsNone()
    {
        var list = JwtAuthenticationOptionsValidator.FormatAlgorithmCodes([]);

        Assert.Equal("[]", list);
    }

    [Fact]
    public void FormatAlgorithmCodes_WhenGivenAList_LeavesItsOrder()
    {
        string[] given =
        [
            AlgorithmCodes.DigitalSignature.RsaSsaPssSha256,
            AlgorithmCodes.DigitalSignature.EcdsaSha256,
        ];
        List<string> codes = [.. given];

        _ = JwtAuthenticationOptionsValidator.FormatAlgorithmCodes(codes);

        Assert.Equal(given, codes);
    }

    #endregion
}
