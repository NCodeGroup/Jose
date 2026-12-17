// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose.EdDsa.Keys;
using NCode.Jose.EdDsa.KeyTypes;
using NCode.Jose.JsonWebKeys;
using NCode.Secrets;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using Xunit;

namespace NCode.Jose.EdDsa.Tests.SpecificationExamples;

/// <summary>
/// Proves that <see cref="SpecificationExample"/> reads a data file and creates the <c>OKP</c> keys its JWKs hold.
/// </summary>
public sealed class SpecificationExampleTests : IAsyncLifetime
{
    /// <summary>
    /// Gets the services the tests resolve the key model and the <c>OKP</c> key type from.
    /// </summary>
    private ServiceProvider ServiceProvider { get; }

    /// <summary>
    /// Gets the key type descriptor of <c>OKP</c> keys.
    /// </summary>
    private ISecretKeyTypeDescriptor Descriptor { get; }

    /// <summary>
    /// Gets the JSON Web Key projection of <c>OKP</c> keys.
    /// </summary>
    private IJsonWebKeyProjection Projection { get; }

    /// <summary>
    /// Initializes the services with the key model, the JOSE library and the <c>OKP</c> key type, and resolves the
    /// <c>OKP</c> key type's descriptor and projection.
    /// </summary>
    public SpecificationExampleTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddEdDsa();
        ServiceProvider = serviceCollection.BuildServiceProvider();
        var keyTypeCatalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        Assert.True(keyTypeCatalog.TryGet(OkpSecretKey.TypeName, out var descriptor));
        Descriptor = descriptor;
        var projectionCatalog = ServiceProvider.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        Assert.True(projectionCatalog.TryGet(OkpSecretKey.TypeName, out var projection));
        Projection = projection;
    }

    /// <summary>
    /// Completes at once: the services are built in the constructor.
    /// </summary>
    public Task InitializeAsync() => Task.CompletedTask;

    /// <summary>
    /// Disposes the services.
    /// </summary>
    public async Task DisposeAsync() => await ServiceProvider.DisposeAsync();

    #region ListFileNames Tests

    [Fact]
    public void ListFileNames_WhenTheFolderHoldsDataFiles_ListsThemInOrdinalOrder()
    {
        var fileNames = SpecificationExample.ListFileNames();

        Assert.Contains("rfc8037-appendix-a.1.json", fileNames);
        Assert.Equal(fileNames.Order(StringComparer.Ordinal), fileNames);
    }

    [Fact]
    public void ListFileNames_EveryListedFile_IsNamedInTheReadme()
    {
        var readme = File.ReadAllText(
            Path.Combine(SpecificationExample.FolderPath, "README.md"),
            SecureEncoding.UTF8
        );

        Assert.All(SpecificationExample.ListFileNames(), fileName =>
            Assert.Contains($"`{fileName}`", readme, StringComparison.Ordinal)
        );
    }

    #endregion

    #region Load Tests

    [Fact]
    public void Load_WhenTheFileIsAnExample_ReadsItsObject()
    {
        var example = SpecificationExample.Load("rfc8037-appendix-a.1.json");

        Assert.Equal("rfc8037-appendix-a.1.json", example.FileName);
        Assert.Equal("Appendix A.1", example.Root.GetProperty("section").GetString());
    }

    #endregion

    #region Payload Property Tests

    [Fact]
    public void Payload_WhenRead_DecodesTheBase64UrlValue()
    {
        var example = SpecificationExample.Parse("x.json", """{"payload":"UGF5bG9hZA"}""");

        Assert.Equal("Payload"u8.ToArray(), example.Payload);
    }

    #endregion

    #region IsKeyExample Property Tests

    [Fact]
    public void IsKeyExample_WhenTheExampleGivesNoSerialization_IsTrue()
    {
        var example = SpecificationExample.Parse("x.json", """{"keys":[{"kty":"OKP"}]}""");

        Assert.True(example.IsKeyExample);
    }

    [Theory]
    [InlineData("compact")]
    [InlineData("flattened")]
    [InlineData("general")]
    public void IsKeyExample_WhenTheExampleGivesASerialization_IsFalse(string form)
    {
        var example = SpecificationExample.Parse("x.json", $$"""{"{{form}}":"a.b.c"}""");

        Assert.False(example.IsKeyExample);
    }

    #endregion

    #region Thumbprint Property Tests

    [Fact]
    public void Thumbprint_WhenTheMemberIsMissing_IsNull()
    {
        var example = SpecificationExample.Parse("x.json", "{}");

        Assert.Null(example.Thumbprint);
    }

    [Fact]
    public void Thumbprint_WhenTheMemberIsAString_IsThatString()
    {
        var example = SpecificationExample.Parse("x.json", """{"thumbprint":"AA"}""");

        Assert.Equal("AA", example.Thumbprint);
    }

    #endregion

    #region Keys Property Tests

    [Fact]
    public void Keys_WhenAnEntryNamesADataFile_ReadsThatFilesKeys()
    {
        var example = SpecificationExample.Parse(
            "x.json",
            """{"keys":[{"kty":"OKP","x":"AA"},"rfc8037-appendix-a.1.json"]}"""
        );

        Assert.Equal(
            ["AA", "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"],
            example.Keys.Select(key => key.GetProperty("x").GetString())
        );
    }

    [Fact]
    public void Keys_WhenReadTwice_ReturnsTheSameList()
    {
        var example = SpecificationExample.Load("rfc8037-appendix-a.1.json");

        Assert.Same(example.Keys, example.Keys);
    }

    #endregion

    #region IsKeyAgreement Property Tests

    [Fact]
    public void IsKeyAgreement_WhenTheSharedSecretIsMissing_IsFalse()
    {
        var example = SpecificationExample.Parse("x.json", "{}");

        Assert.False(example.IsKeyAgreement);
    }

    [Fact]
    public void IsKeyAgreement_WhenTheSharedSecretIsPresent_IsTrue()
    {
        var example = SpecificationExample.Parse("x.json", """{"sharedSecret":"Wg"}""");

        Assert.True(example.IsKeyAgreement);
    }

    #endregion

    #region EphemeralSecret Property Tests

    [Fact]
    public void EphemeralSecret_WhenRead_DecodesTheBase64UrlValue()
    {
        var example = SpecificationExample.Parse("x.json", """{"ephemeralSecret":"U2VjcmV0"}""");

        Assert.Equal("Secret"u8.ToArray(), example.EphemeralSecret);
    }

    #endregion

    #region Header Property Tests

    [Fact]
    public void Header_WhenRead_IsTheHeaderObject()
    {
        var example = SpecificationExample.Parse("x.json", """{"header":{"alg":"ECDH-ES"}}""");

        Assert.Equal("ECDH-ES", example.Header.GetProperty("alg").GetString());
    }

    #endregion

    #region SharedSecret Property Tests

    [Fact]
    public void SharedSecret_WhenRead_DecodesTheBase64UrlValue()
    {
        var example = SpecificationExample.Parse("x.json", """{"sharedSecret":"Wg"}""");

        Assert.Equal("Z"u8.ToArray(), example.SharedSecret);
    }

    #endregion

    #region GetSerialization Tests

    [Fact]
    public void GetSerialization_WhenTheFormIsAString_ReturnsTheString()
    {
        var example = SpecificationExample.Parse("x.json", """{"compact":"a.b.c"}""");

        Assert.Equal("a.b.c", example.GetSerialization("compact"));
    }

    [Fact]
    public void GetSerialization_WhenTheFormIsAnObject_ReturnsItsJson()
    {
        var example = SpecificationExample.Parse("x.json", """{"flattened":{"payload":"b"}}""");

        Assert.Equal("""{"payload":"b"}""", example.GetSerialization("flattened"));
    }

    [Fact]
    public void GetSerialization_WhenTheFormIsMissing_ReturnsNull()
    {
        var example = SpecificationExample.Parse("x.json", """{"compact":"a.b.c"}""");

        Assert.Null(example.GetSerialization("general"));
    }

    #endregion

    #region CreateKey Tests

    [Fact]
    public void CreateKey_WhenTheJwkHasD_CreatesAPrivateKeyUnderItsKid()
    {
        var jwk = JsonElement.Parse(
            """{"kty":"OKP","crv":"X25519","kid":"Bob","d":"XasIfmJKikt54X-Lg4AO5m87sSkmGLb9HC-LJ_-I4Os"}"""
        );

        var secretKey = SpecificationExample.CreateKey(Descriptor, Projection, jwk);

        var okpSecretKey = Assert.IsAssignableFrom<OkpSecretKey>(secretKey);
        Assert.True(okpSecretKey.HasPrivateKey);
        Assert.Equal(OkpCurves.X25519Name, okpSecretKey.CurveName);
        Assert.Equal("Bob", okpSecretKey.KeyId);
    }

    [Fact]
    public void CreateKey_WhenTheJwkHasNoD_ImportsItsPublicKey()
    {
        var jwk = JsonElement.Parse(
            """{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"""
        );

        var secretKey = SpecificationExample.CreateKey(Descriptor, Projection, jwk);

        var okpSecretKey = Assert.IsAssignableFrom<OkpSecretKey>(secretKey);
        Assert.False(okpSecretKey.HasPrivateKey);
        Assert.Equal(OkpCurves.Ed25519Name, okpSecretKey.CurveName);
    }

    [Fact]
    public void CreateKey_WhenTheKeyTypeIsNotOkp_ThrowsNotSupportedException()
    {
        var jwk = JsonElement.Parse("""{"kty":"oct","k":"AA"}""");

        var exception = Assert.Throws<NotSupportedException>(() =>
            SpecificationExample.CreateKey(Descriptor, Projection, jwk)
        );

        Assert.Equal("The key type 'oct' is not supported.", exception.Message);
    }

    #endregion

    #region CreatePrivateKey Tests

    [Fact]
    public void CreatePrivateKey_WhenTheCurveIsUnknown_ThrowsNotSupportedException()
    {
        var exception = Assert.Throws<NotSupportedException>(() =>
            SpecificationExample.CreatePrivateKey(
                Descriptor,
                new KeyMetadata(),
                "P-256",
                new byte[32]
            )
        );

        Assert.Equal("The curve 'P-256' is not supported.", exception.Message);
    }

    #endregion
}
