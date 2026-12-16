// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.SdJwt.Presentation;

namespace NCode.Jwt.SdJwt.Tests.Presentation;

// The options copy the disclosures when they are set (ADR-1686).
public sealed class SdJwtPresentationParametersTests
{
    /// <summary>
    /// The issuer-signed JWT of the SD-JWTs the tests present, which the options never read.
    /// </summary>
    private const string IssuerJwt = "eyJhbGciOiJFUzI1NiJ9.eyJfc2RfYWxnIjoic2hhLTI1NiJ9.c2ln";

    #region Disclosures Property Tests

    [Fact]
    public void Disclosures_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        var disclosure = Disclosure.Parse(SpecVectors.EmailDisclosure);
        List<Disclosure> disclosures = [disclosure];
        var options = new SdJwtPresentationParameters
        {
            SdJwt = new SelectiveDisclosureJwt(IssuerJwt, [disclosure], keyBindingJwt: null),
            Disclosures = disclosures,
        };

        disclosures.Clear();

        Assert.Same(disclosure, Assert.Single(options.Disclosures));
    }

    [Fact]
    public void Disclosures_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new SdJwtPresentationParameters
            {
                SdJwt = new SelectiveDisclosureJwt(IssuerJwt, [], keyBindingJwt: null),
                Disclosures = null!,
            }
        );

        Assert.Equal("value", exception.ParamName);
    }

    #endregion
}
