// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests.SpecificationExamples;

/// <summary>
/// Proves that <see cref="SpecificationExample"/> reads a data file and creates the keys its JWKs hold.
/// </summary>
public sealed class SpecificationExampleTests : IAsyncLifetime
{
    private ServiceProvider ServiceProvider { get; }

    public SpecificationExampleTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();
    }

    private ISecretKeyFactory SecretKeyFactory =>
        ServiceProvider.GetRequiredService<ISecretKeyFactory>();

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync() => await ServiceProvider.DisposeAsync();

    #region ListFileNames Tests

    [Fact]
    public void ListFileNames_WhenTheFolderHoldsDataFiles_ListsThemInOrdinalOrder()
    {
        var fileNames = SpecificationExample.ListFileNames();

        Assert.Contains("rfc7515-appendix-a.1.json", fileNames);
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

    #region Forms Property Tests

    [Fact]
    public void Forms_WhenRead_ListsCompactFlattenedAndGeneral()
    {
        var forms = SpecificationExample.Forms;

        Assert.Equal(["compact", "flattened", "general"], forms);
    }

    #endregion

    #region Load Tests

    [Fact]
    public void Load_WhenTheFileIsAnExample_ReadsItsObject()
    {
        var example = SpecificationExample.Load("rfc7515-appendix-a.1.json");

        Assert.Equal("rfc7515-appendix-a.1.json", example.FileName);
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

    #region IsEncrypted Property Tests

    [Fact]
    public void IsEncrypted_WhenThePlaintextIsMissing_IsFalse()
    {
        var example = SpecificationExample.Parse("x.json", """{"payload":"UGF5bG9hZA"}""");

        Assert.False(example.IsEncrypted);
    }

    [Fact]
    public void IsEncrypted_WhenThePlaintextIsPresent_IsTrue()
    {
        var example = SpecificationExample.Parse("x.json", """{"plaintext":"UGxhaW50ZXh0"}""");

        Assert.True(example.IsEncrypted);
    }

    #endregion

    #region Plaintext Property Tests

    [Fact]
    public void Plaintext_WhenRead_DecodesTheBase64UrlValue()
    {
        var example = SpecificationExample.Parse("x.json", """{"plaintext":"UGxhaW50ZXh0"}""");

        Assert.Equal("Plaintext"u8.ToArray(), example.Plaintext);
    }

    #endregion

    #region ContentEncryptionKey Property Tests

    [Fact]
    public void ContentEncryptionKey_WhenRead_DecodesTheBase64UrlValue()
    {
        var example = SpecificationExample.Parse("x.json", """{"cek":"S2V5"}""");

        Assert.Equal("Key"u8.ToArray(), example.ContentEncryptionKey);
    }

    #endregion

    #region IsDetached Property Tests

    [Fact]
    public void IsDetached_WhenTheMemberIsMissing_IsFalse()
    {
        var example = SpecificationExample.Parse("x.json", "{}");

        Assert.False(example.IsDetached);
    }

    [Fact]
    public void IsDetached_WhenTheMemberIsTrue_IsTrue()
    {
        var example = SpecificationExample.Parse("x.json", """{"detached":true}""");

        Assert.True(example.IsDetached);
    }

    #endregion

    #region IsKeyExample Property Tests

    [Fact]
    public void IsKeyExample_WhenTheExampleGivesNoSerialization_IsTrue()
    {
        var example = SpecificationExample.Parse("x.json", """{"keys":[{"kty":"oct","k":"AA"}]}""");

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
            """{"keys":[{"kty":"oct","k":"AA"},"rfc7515-appendix-a.1.json"]}"""
        );

        Assert.Equal(
            [
                "AA",
                "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow",
            ],
            example.Keys.Select(key => key.GetProperty("k").GetString())
        );
    }

    [Fact]
    public void Keys_WhenReadTwice_ReturnsTheSameList()
    {
        var example = SpecificationExample.Load("rfc7520-section-4.5.json");

        Assert.Same(example.Keys, example.Keys);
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
    public void CreateKey_WhenTheJwkIsOct_CreatesASymmetricKeyUnderItsKid()
    {
        var jwk = JsonElement.Parse("""{"kty":"oct","kid":"hmac","k":"AAECAwQFBgcICQoLDA0ODw"}""");

        var secretKey = SpecificationExample.CreateKey(SecretKeyFactory, jwk);

        Assert.IsAssignableFrom<SymmetricSecretKey>(secretKey);
        Assert.Equal("hmac", secretKey.KeyId);
        Assert.Equal(128, secretKey.KeySizeBits);
    }

    [Fact]
    public void CreateKey_WhenTheKeyTypeIsUnknown_ThrowsNotSupportedException()
    {
        var jwk = JsonElement.Parse("""{"kty":"OKP"}""");

        var exception = Assert.Throws<NotSupportedException>(() =>
            SpecificationExample.CreateKey(SecretKeyFactory, jwk)
        );

        Assert.Equal("The key type 'OKP' is not supported.", exception.Message);
    }

    #endregion
}
