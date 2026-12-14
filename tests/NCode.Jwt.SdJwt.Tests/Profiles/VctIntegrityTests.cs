// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Jwt.SdJwt.Profiles;

namespace NCode.Jwt.SdJwt.Tests.Profiles;

// See ADR-1653 decisions 3 and 4.
public class VctIntegrityTests
{
    /// <summary>
    /// Gets the octets of the Type Metadata document the expressions name.
    /// </summary>
    private static byte[] Document { get; } =
        SecureEncoding.UTF8.GetBytes("""{"vct":"https://credentials.example/identity"}""");

    /// <summary>
    /// Gets the octets of another Type Metadata document.
    /// </summary>
    private static byte[] OtherDocument { get; } =
        SecureEncoding.UTF8.GetBytes("""{"vct":"https://credentials.example/other"}""");

    /// <summary>
    /// Computes the hash of a document with the named algorithm.
    /// </summary>
    /// <param name="algorithm">The algorithm name: <c>sha256</c>, <c>sha384</c> or <c>sha512</c>.</param>
    /// <param name="document">The octets of the document.</param>
    /// <returns>The hash.</returns>
    private static byte[] Hash(string algorithm, byte[] document) =>
        algorithm switch
        {
            "sha256" => SHA256.HashData(document),
            "sha384" => SHA384.HashData(document),
            _ => SHA512.HashData(document),
        };

    /// <summary>
    /// Writes the hash expression of a document: the algorithm, a dash and the standard base64 of its hash.
    /// </summary>
    /// <param name="algorithm">The algorithm name.</param>
    /// <param name="document">The octets of the document.</param>
    /// <returns>The expression.</returns>
    private static string Expression(string algorithm, byte[] document)
    {
        var hash = Hash(algorithm, document);
        return algorithm + "-" + BinaryTextEncoding.EncodeToString(hash, BinaryTextFormat.Base64);
    }

    #region IsWellFormed Tests

    [Theory]
    [InlineData("sha256-AAAA")]
    [InlineData("sha256-AAAA  sha384-AAAA")]
    [InlineData("sha256-AAAA?ct=json")]
    [InlineData("sha3256-AAAA")]
    public void IsWellFormed_Expressions_IsTrue(string value)
    {
        Assert.True(VctIntegrity.IsWellFormed(value));
    }

    [Fact]
    public void IsWellFormed_ExpressionOfADocument_IsTrue()
    {
        var value = Expression("sha256", Document);

        Assert.True(VctIntegrity.IsWellFormed(value));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("sha256")]
    [InlineData("-AAAA")]
    [InlineData("sha256-")]
    [InlineData("sha256-?ct=json")]
    [InlineData("sha_256-AAAA")]
    [InlineData("sha256-AAA!")]
    [InlineData("sha256-AAAAA")]
    [InlineData("sha256-AA\tAA")]
    [InlineData("sha256-AAAA sha256")]
    public void IsWellFormed_Malformed_IsFalse(string value)
    {
        Assert.False(VctIntegrity.IsWellFormed(value));
    }

    #endregion

    #region Matches Tests

    [Theory]
    [InlineData("sha256")]
    [InlineData("sha384")]
    [InlineData("sha512")]
    public void Matches_ExpressionOfTheDocument_IsTrue(string algorithm)
    {
        var value = Expression(algorithm, Document);

        Assert.True(VctIntegrity.Matches(value, Document));
    }

    [Fact]
    public void Matches_WrongDigestBesideTheRightOne_IsTrue()
    {
        var value = Expression("sha384", OtherDocument) + " " + Expression("sha384", Document);

        Assert.True(VctIntegrity.Matches(value, Document));
    }

    [Fact]
    public void Matches_OptionsAfterTheDigest_IsTrue()
    {
        var value = Expression("sha256", Document) + "?ct=json";

        Assert.True(VctIntegrity.Matches(value, Document));
    }

    [Fact]
    public void Matches_OtherDocument_IsFalse()
    {
        var value = Expression("sha256", Document);

        Assert.False(VctIntegrity.Matches(value, OtherDocument));
    }

    [Fact]
    public void Matches_StrongestAlgorithmIsWrong_IsFalse()
    {
        var value = Expression("sha256", Document) + " " + Expression("sha512", OtherDocument);

        Assert.False(VctIntegrity.Matches(value, Document));
    }

    [Fact]
    public void Matches_UnknownAlgorithm_IsFalse()
    {
        Assert.False(VctIntegrity.Matches("sha3256-AAAA", Document));
    }

    #endregion
}
