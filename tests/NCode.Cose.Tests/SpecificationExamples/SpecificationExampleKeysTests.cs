// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Proves that <see cref="SpecificationExampleKeys"/> creates each example key with the key identifier it is given and
/// refuses a name that no example key has.
/// </summary>
public sealed class SpecificationExampleKeysTests
{
    #region Create Tests

    [Theory]
    [InlineData(SpecificationExampleKeys.P256)]
    [InlineData(SpecificationExampleKeys.P384)]
    [InlineData(SpecificationExampleKeys.P521)]
    [InlineData(SpecificationExampleKeys.Alice)]
    [InlineData(SpecificationExampleKeys.Ed448)]
    [InlineData(SpecificationExampleKeys.Rsa)]
    [InlineData(SpecificationExampleKeys.Aes128)]
    [InlineData(SpecificationExampleKeys.Aes192)]
    [InlineData(SpecificationExampleKeys.Aes256)]
    [InlineData(SpecificationExampleKeys.Hmac256)]
    [InlineData(SpecificationExampleKeys.Hmac384)]
    [InlineData(SpecificationExampleKeys.Hmac512)]
    [InlineData(SpecificationExampleKeys.Meriadoc)]
    [InlineData(SpecificationExampleKeys.Bilbo)]
    [InlineData(SpecificationExampleKeys.X25519One)]
    [InlineData(SpecificationExampleKeys.X25519Bob)]
    [InlineData(SpecificationExampleKeys.X25519Alice)]
    public async Task Create_ExampleKeyName_SetsTheKeyId(string name)
    {
        await using var host = new CoseTestHost();

        var key = SpecificationExampleKeys.Create(host, name, "example");

        Assert.Equal("example", key.KeyId);
    }

    [Fact]
    public async Task Create_UnknownName_ThrowsArgumentOutOfRange()
    {
        await using var host = new CoseTestHost();

        var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            SpecificationExampleKeys.Create(host, "unknown", null)
        );

        Assert.Equal("name", exception.ParamName);
    }

    #endregion
}
