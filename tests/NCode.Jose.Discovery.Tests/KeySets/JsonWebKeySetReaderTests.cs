// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Testing;
using NCode.Buffers;
using NCode.Jose.Discovery.KeySets;
using NCode.Jose.JsonWebKeys;
using NCode.Secrets;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.Discovery.Tests.KeySets;

/// <summary>
/// Provides unit tests for the <see cref="JsonWebKeySetReader"/> class.
/// </summary>
public class JsonWebKeySetReaderTests : IAsyncLifetime
{
    private static Uri Address { get; } = new("https://issuer.example/jwks?tenant=1");

    private ServiceProvider Services { get; }
    private FakeLogger<JsonWebKeySetReader> ReaderLogger { get; } = new();
    private JsonWebKeySetReader Reader { get; }

    public JsonWebKeySetReaderTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        Services = serviceCollection.BuildServiceProvider();

        var projectionCatalog = Services.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        var keyTypeCatalog = Services.GetRequiredService<ISecretKeyTypeCatalog>();
        Reader = new JsonWebKeySetReader(projectionCatalog, keyTypeCatalog, ReaderLogger);
    }

    /// <inheritdoc />
    public Task InitializeAsync() => Task.CompletedTask;

    /// <inheritdoc />
    public async Task DisposeAsync()
    {
        await Services.DisposeAsync();
    }

    private string CreateOneKeySet(string keyId)
    {
        var key = DiscoveryTestKeys.CreateSigningKey(Services, keyId);
        return DiscoveryTestKeys.CreateKeySet(Services, key);
    }

    /// <summary>
    /// Inserts the members, followed by a comma, ahead of the members of a key set document.
    /// </summary>
    private static string InsertMembers(string keySet, string members)
    {
        const string opening = """{"keys":[""";
        Assert.StartsWith(opening, keySet);
        return string.Concat(opening, members, keySet.AsSpan(opening.Length));
    }

    #region Read Tests

    [Fact]
    public void Read_WhenTheSetHoldsTwoKeys_ReturnsBothPublicKeysWithTheirMetadata()
    {
        var first = DiscoveryTestKeys.CreateSigningKey(Services, "key-1");
        var second = DiscoveryTestKeys.CreateSigningKey(Services, "key-2");
        var json = DiscoveryTestKeys.CreateKeySet(Services, first, second);
        var document = JsonElement.Parse(json);

        var keys = Reader.Read(document, Address);

        Assert.Equal(2, keys.Count);
        Assert.Equal(["key-1", "key-2"], keys.Select(key => key.KeyId));
        Assert.All(keys, key => Assert.Equal("ES256", key.Metadata.Algorithm));
    }

    [Fact]
    public void Read_WhenTheSetHoldsAKey_ReturnsACollectionNoCallerCanChange()
    {
        var document = JsonElement.Parse(CreateOneKeySet("key-1"));

        var keys = Reader.Read(document, Address);

        var collection = Assert.IsAssignableFrom<ICollection<SecretKey>>(keys);
        Assert.True(
            collection.IsReadOnly,
            "The keys every caller shares can be changed through a cast."
        );
    }

    [Fact]
    public void Read_WhenTheKeysArrayIsEmpty_ReturnsNoKey()
    {
        var document = JsonElement.Parse("""{"keys":[]}""");

        var keys = Reader.Read(document, Address);

        Assert.Empty(keys);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"keys":{}}""")]
    public void Read_WhenTheDocumentHasNoKeysArray_ThrowsDocumentInvalid(string json)
    {
        var document = JsonElement.Parse(json);

        var exception = Assert.Throws<DiscoveryException>(() => Reader.Read(document, Address));

        Assert.Equal(DiscoveryFailureCodes.DocumentInvalid, exception.FailureCode);
        Assert.Equal(
            "The key set at https://issuer.example/jwks has no 'keys' array.",
            exception.Message
        );
    }

    [Fact]
    public void Read_WhenAKeyCarriesPrivateMaterial_ThrowsPrivateKeyRefusedWithoutTheMaterial()
    {
        var keySet = CreateOneKeySet("key-1");
        var json = keySet.Replace("]}", """,{"kty":"oct","k":"c2VjcmV0"}]}""");
        var document = JsonElement.Parse(json);

        var exception = Assert.Throws<DiscoveryException>(() => Reader.Read(document, Address));

        Assert.Equal(DiscoveryFailureCodes.PrivateKeyRefused, exception.FailureCode);
        Assert.Contains("position 1", exception.Message);
        Assert.DoesNotContain("c2VjcmV0", exception.Message);
    }

    [Fact]
    public void Read_WhenEachKeyCarriesAnEmptyOth_ReturnsEveryKey()
    {
        var first = DiscoveryTestKeys.CreateSigningKey(Services, "key-1");
        var second = DiscoveryTestKeys.CreateSigningKey(Services, "key-2");
        var keySet = DiscoveryTestKeys.CreateKeySet(Services, first, second);
        var json = keySet.Replace("\"kty\":\"EC\"", "\"kty\":\"EC\",\"oth\":[]");
        Assert.Equal(2, json.Split("\"oth\":[]").Length - 1);
        var document = JsonElement.Parse(json);

        var keys = Reader.Read(document, Address);

        Assert.Equal(["key-1", "key-2"], keys.Select(key => key.KeyId));
        Assert.Empty(ReaderLogger.Collector.GetSnapshot());
    }

    [Fact]
    public void Read_WhenAKeysOthListsAPrime_ThrowsPrivateKeyRefusedWithoutTheMaterial()
    {
        var keySet = CreateOneKeySet("key-1");
        var json = keySet.Replace(
            "\"kty\":\"EC\"",
            "\"kty\":\"EC\",\"oth\":[{\"r\":\"c2VjcmV0\"}]"
        );
        Assert.Contains("c2VjcmV0", json, StringComparison.Ordinal);
        var document = JsonElement.Parse(json);

        var exception = Assert.Throws<DiscoveryException>(() => Reader.Read(document, Address));

        Assert.Equal(DiscoveryFailureCodes.PrivateKeyRefused, exception.FailureCode);
        Assert.Contains("position 0", exception.Message);
        Assert.DoesNotContain("c2VjcmV0", exception.Message);
    }

    [Fact]
    public void Read_WhenSomeMembersCannotBeImported_SkipsThemAndReturnsTheValidKey()
    {
        const string unusable = """
            42,{},{"kty":"unknown","x":"AQ"},{"kty":"oct","kid":"symmetric"},{"kty":"EC","kid":"broken","crv":"P-256","x":"AQ","y":"AQ"},
            """;
        var json = InsertMembers(CreateOneKeySet("key-1"), unusable);
        var document = JsonElement.Parse(json);

        var keys = Reader.Read(document, Address);

        var key = Assert.Single(keys);
        Assert.Equal("key-1", key.KeyId);
    }

    // .NET's RSA import throws IndexOutOfRangeException for an RSA key whose exponent is empty, which the RSA
    // projection refuses first, so the reader skips the key as one it can't import.
    [Fact]
    public void Read_WhenAnRsaKeyHasAnEmptyExponent_SkipsItAndReturnsTheValidKey()
    {
        using var rsa = RSA.Create(2048);
        var parameters = rsa.ExportParameters(includePrivateParameters: false);
        Assert.NotNull(parameters.Modulus);
        var modulus = BinaryTextEncoding.EncodeToString(
            parameters.Modulus,
            BinaryTextFormat.Base64UrlStrict
        );
        var unusable = $$"""{"kty":"RSA","kid":"empty-e","n":"{{modulus}}","e":""},""";
        var json = InsertMembers(CreateOneKeySet("key-1"), unusable);
        var document = JsonElement.Parse(json);

        var keys = Reader.Read(document, Address);

        var key = Assert.Single(keys);
        Assert.Equal("key-1", key.KeyId);
    }

    [Fact]
    public void Read_WhenAKeyCannotBeImported_LogsItAtDebugWithItsKeyIdAndTypeAndWithoutTheQuery()
    {
        const string broken = """{"kty":"EC","kid":"broken","crv":"P-256","x":"AQ","y":"AQ"},""";
        var json = InsertMembers(CreateOneKeySet("key-1"), broken);
        var document = JsonElement.Parse(json);

        Reader.Read(document, Address);

        var record = Assert.Single(ReaderLogger.Collector.GetSnapshot());
        Assert.Equal(LogLevel.Debug, record.Level);
        Assert.Equal(1001, record.Id.Id);
        Assert.Contains("broken", record.Message);
        Assert.Contains("EC", record.Message);
        Assert.Contains("https://issuer.example/jwks", record.Message);
        Assert.DoesNotContain("tenant", record.Message);
        Assert.NotNull(record.Exception);
    }

    #endregion
}
