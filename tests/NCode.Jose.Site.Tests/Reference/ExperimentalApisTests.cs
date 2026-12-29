// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Reflection;

namespace NCode.Jose.Site.Reference;

public class ExperimentalApisTests
{
    /// <summary>
    /// The name of this class, which each fixture's name starts with.
    /// </summary>
    private const string Fixtures = nameof(ExperimentalApisTests);

    #region GetExperimentalApis Tests

    [Fact]
    public void GetExperimentalApis_WhenGivenFixtures_ListsTheMarkedTypesAndMembers()
    {
        var apis = ExperimentalApis.GetExperimentalApis([
            typeof(ExperimentalFixture),
            typeof(StableFixture),
        ]);

        Assert.Equal(
            [
                $"NCJEXP0001 F:{Fixtures}.StableFixture.Marked",
                $"NCJEXP0002 P:{Fixtures}.StableFixture.MarkedUse",
                $"NCJEXP0002 T:{Fixtures}.ExperimentalFixture",
            ],
            apis
        );
    }

    [Fact]
    public void GetExperimentalApis_WhenGivenJoseAbstractions_ListsItsDraftApis()
    {
        var apis = ExperimentalApis.GetExperimentalApis(
            GetTypes("NCode.Jose.Abstractions")
        );

        Assert.Equal(
            [
                "NCJEXP0001 F:JoseClaimNames.Payload.AkaVcts",
                "NCJEXP0001 F:JoseClaimNames.Payload.Vct",
                "NCJEXP0001 F:JoseClaimNames.Payload.VctIntegrity",
                "NCJEXP0001 F:JoseTokenTypes.SdJwtVc",
                "NCJEXP0002 F:JoseClaimNames.Payload.Status",
                "NCJEXP0002 F:JoseClaimNames.Payload.StatusList",
                "NCJEXP0002 F:JoseClaimNames.Payload.Ttl",
                "NCJEXP0002 F:JoseTokenTypes.StatusListJwt",
                "NCJEXP0002 T:IStatusListTokenResolver",
                "NCJEXP0002 T:StatusListException",
                "NCJEXP0002 T:StatusListFailureCodes",
                "NCJEXP0002 T:StatusListMemberNames",
                "NCJEXP0002 T:StatusListReference",
                "NCJEXP0002 T:StatusListToken",
                "NCJEXP0002 T:TokenStatusList",
                "NCJEXP0002 T:TokenStatuses",
            ],
            apis
        );
    }

    [Fact]
    public void GetExperimentalApis_WhenGivenJwtAbstractions_ListsItsDraftApis()
    {
        var apis = ExperimentalApis.GetExperimentalApis(
            GetTypes("NCode.Jwt.Abstractions")
        );

        Assert.Equal(
            [
                "NCJEXP0002 F:JwtValidationFailureCodes.InvalidStatusList",
                "NCJEXP0002 F:JwtValidationFailureCodes.InvalidStatusReference",
                "NCJEXP0002 F:JwtValidationFailureCodes.StatusIndexOutOfRange",
                "NCJEXP0002 F:JwtValidationFailureCodes.StatusListRejected",
                "NCJEXP0002 F:JwtValidationFailureCodes.StatusListTooLarge",
                "NCJEXP0002 F:JwtValidationFailureCodes.StatusListUnavailable",
                "NCJEXP0002 F:JwtValidationFailureCodes.TokenRevoked",
                "NCJEXP0002 F:JwtValidationFailureCodes.TokenStatusRefused",
                "NCJEXP0002 F:JwtValidationFailureCodes.TokenSuspended",
                "NCJEXP0002 M:JwtValidationParametersExtensions.ValidateTokenStatus",
                "NCJEXP0002 P:JwtIssuanceParameters.StatusListReference",
                "NCJEXP0002 P:JwtProfileBuilder.StatusListReference",
                "NCJEXP0002 T:IJwtStatusListTokenReader",
                "NCJEXP0002 T:StatusListTokenBuilder",
                "NCJEXP0002 T:StatusListTokenProfileExtensions",
                "NCJEXP0002 T:StatusListTokenRequirement",
                "NCJEXP0002 T:TokenStatusRequirement",
            ],
            apis
        );
    }

    [Fact]
    public void GetExperimentalApis_WhenGivenCwtAbstractions_ListsItsDraftApis()
    {
        var apis = ExperimentalApis.GetExperimentalApis(
            GetTypes("NCode.Cwt.Abstractions")
        );

        Assert.Equal(
            [
                "NCJEXP0002 F:CwtClaimKeys.Status",
                "NCJEXP0002 F:CwtClaimKeys.StatusList",
                "NCJEXP0002 F:CwtClaimKeys.TimeToLive",
                "NCJEXP0002 F:CwtValidationFailureCodes.InvalidStatusList",
                "NCJEXP0002 F:CwtValidationFailureCodes.InvalidStatusReference",
                "NCJEXP0002 F:CwtValidationFailureCodes.StatusIndexOutOfRange",
                "NCJEXP0002 F:CwtValidationFailureCodes.StatusListRejected",
                "NCJEXP0002 F:CwtValidationFailureCodes.StatusListTooLarge",
                "NCJEXP0002 F:CwtValidationFailureCodes.StatusListUnavailable",
                "NCJEXP0002 F:CwtValidationFailureCodes.TokenRevoked",
                "NCJEXP0002 F:CwtValidationFailureCodes.TokenStatusRefused",
                "NCJEXP0002 F:CwtValidationFailureCodes.TokenSuspended",
                "NCJEXP0002 P:CwtIssuanceParameters.StatusListReference",
                "NCJEXP0002 P:CwtValidationParameters.TokenStatusCheck",
                "NCJEXP0002 T:CwtStatusListTokenParameters",
                "NCJEXP0002 T:CwtTokenStatusCheck",
                "NCJEXP0002 T:ICwtStatusListTokenService",
            ],
            apis
        );
    }

    [Fact]
    public void GetExperimentalApis_WhenGivenSdJwt_ListsItsDraftApis()
    {
        var apis = ExperimentalApis.GetExperimentalApis(GetTypes("NCode.Jwt.SdJwt"));

        Assert.Equal(
            [
                "NCJEXP0001 F:SdJwtVerificationFailureCodes.InvalidCredentialType",
                "NCJEXP0001 F:SdJwtVerificationFailureCodes.InvalidVctIntegrity",
                "NCJEXP0001 F:SdJwtVerificationFailureCodes.VctIntegrityMismatch",
                "NCJEXP0001 M:SdJwtVerificationResult.Success",
                "NCJEXP0001 P:SdJwtProfiles.SdJwtVc",
                "NCJEXP0001 P:SdJwtVerificationParameters.TypeMetadataDocument",
                "NCJEXP0001 P:SdJwtVerificationResult.CredentialType",
                "NCJEXP0001 P:SdJwtVerificationResult.CredentialTypeAliases",
                "NCJEXP0001 P:SdJwtVerificationResult.IssuerCertificateSubject",
                "NCJEXP0002 P:SdJwtIssuanceParameters.StatusListReference",
                "NCJEXP0002 P:SdJwtVerificationParameters.StatusCheck",
                "NCJEXP0002 P:SdJwtVerificationResult.IsStatusUnavailable",
                "NCJEXP0002 T:ISdJwtStatusResolver",
                "NCJEXP0002 T:SdJwtStatusCheck",
                "NCJEXP0002 T:SdJwtStatusListResolver",
            ],
            apis
        );
    }

    [Fact]
    public void GetExperimentalApis_WhenGivenDiscoveryAbstractions_ListsItsDraftApis()
    {
        var apis = ExperimentalApis.GetExperimentalApis(
            GetTypes("NCode.Jose.Discovery.Abstractions")
        );

        Assert.Equal(
            [
                "NCJEXP0001 F:ProviderMetadataKinds.JwtVcIssuer",
                "NCJEXP0001 P:ProviderMetadata.Jwks",
                "NCJEXP0002 T:StatusListTokenResolverOptions",
            ],
            apis
        );
    }

    [Fact]
    public void GetExperimentalApis_WhenGivenDiscovery_ListsItsDraftApis()
    {
        var apis = ExperimentalApis.GetExperimentalApis(GetTypes("NCode.Jose.Discovery"));

        Assert.Equal(
            [
                "NCJEXP0002 F:DiscoveryHttpClientNames.StatusList",
                "NCJEXP0002 T:StatusListTokenResolverRegistration",
            ],
            apis
        );
    }

    #endregion

    #region GetUnmarkedUses Tests

    [Fact]
    public void GetUnmarkedUses_WhenGivenFixtures_ListsTheUnmarkedMember()
    {
        var uses = ExperimentalApis.GetUnmarkedUses([
            typeof(ExperimentalFixture),
            typeof(StableFixture),
        ]);

        Assert.Equal(
            [
                $"{Fixtures}.StableFixture.UnmarkedUse names {Fixtures}.ExperimentalFixture",
            ],
            uses
        );
    }

    [Fact]
    public void GetUnmarkedUses_WhenGivenEveryPackage_ReturnsNone()
    {
        var source = Path.Combine(RepositoryRoot.Find(), "src");
        var types = Directory
            .GetDirectories(source)
            .Select(Path.GetFileName)
            .OfType<string>()
            .Where(name => File.Exists(Path.Combine(source, name, name + ".csproj")))
            .SelectMany(GetTypes);

        var uses = ExperimentalApis.GetUnmarkedUses(types);

        Assert.Empty(uses);
    }

    #endregion

    /// <summary>
    /// Gets the exported types of the package assembly with the given name.
    /// </summary>
    private static Type[] GetTypes(string package) =>
        Assembly.Load(new AssemblyName(package)).GetExportedTypes();

    /// <summary>
    /// A type that carries the attribute itself, as an experimental package type does.
    /// </summary>
    [Experimental("NCJEXP0002")]
    private sealed class ExperimentalFixture
    {
        /// <summary>
        /// Gets a member, which the type's own attribute covers.
        /// </summary>
        public int Value { get; init; }
    }

    /// <summary>
    /// A type without the attribute, with members that carry it and members that don't.
    /// </summary>
    private sealed class StableFixture
    {
        /// <summary>
        /// A constant that carries the attribute.
        /// </summary>
        [Experimental("NCJEXP0001")]
        public const string Marked = "marked";

        /// <summary>
        /// A constant without the attribute, which names no experimental type.
        /// </summary>
        public const string Unmarked = "unmarked";

        /// <summary>
        /// Gets a member that names the experimental type and carries the attribute.
        /// </summary>
        [Experimental("NCJEXP0002")]
        public ExperimentalFixture? MarkedUse { get; init; }

        /// <summary>
        /// Gets a member that names the experimental type without the attribute.
        /// </summary>
        public IReadOnlyList<ExperimentalFixture> UnmarkedUse { get; init; } = [];
    }
}
