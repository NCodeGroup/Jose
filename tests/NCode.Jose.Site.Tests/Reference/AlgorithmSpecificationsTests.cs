// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Site.Reference;

public class AlgorithmSpecificationsTests
{
    #region ToLinks Tests

    [Theory]
    [InlineData(
        "RFC 7518 §3.2",
        "[RFC 7518 §3.2](https://www.rfc-editor.org/rfc/rfc7518#section-3.2)"
    )]
    [InlineData(
        "RFC 7516 §4.1.3",
        "[RFC 7516 §4.1.3](https://www.rfc-editor.org/rfc/rfc7516#section-4.1.3)"
    )]
    [InlineData(
        "W3C Web Cryptography API",
        "[W3C Web Cryptography API](https://www.w3.org/TR/WebCryptoAPI/)"
    )]
    [InlineData(
        "RFC 7518 §4.6, RFC 8037 §3.2",
        "[RFC 7518 §4.6](https://www.rfc-editor.org/rfc/rfc7518#section-4.6), "
            + "[RFC 8037 §3.2](https://www.rfc-editor.org/rfc/rfc8037#section-3.2)"
    )]
    public void ToLinks_WhenGivenCitations_LinksEachOne(
        string specification,
        string expected
    )
    {
        var links = AlgorithmSpecifications.ToLinks(specification);

        Assert.Equal(expected, links);
    }

    #endregion

    #region LinkOf Tests

    [Fact]
    public void LinkOf_WhenTheAlgorithmHasASpecification_LinksIt()
    {
        var link = AlgorithmSpecifications.LinkOf(
            AlgorithmSpecifications.SdJwt,
            "sha-256"
        );

        Assert.Equal(
            "[RFC 9901 §4.1.1](https://www.rfc-editor.org/rfc/rfc9901#section-4.1.1)",
            link
        );
    }

    #endregion

    #region SdJwt Property Tests

    [Fact]
    public async Task SdJwt_WhenComparedWithTheRegisteredAlgorithms_NamesOnlyRegisteredOnes()
    {
        var eachPackage = await RegisteredAlgorithms.ReadEachPackageAsync(
            CancellationToken.None
        );
        var names = eachPackage[^1].Digests.Select(x => x.Name).ToHashSet();

        Assert.All(AlgorithmSpecifications.SdJwt.Keys, name =>
            Assert.Contains(name, names)
        );
    }

    #endregion
}
