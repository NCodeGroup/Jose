// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using NCode.Cose.Algorithms;

namespace NCode.Cose.Tests;

// The recipient copies its header bucket when it is set, so a change to the caller's dictionary afterwards changes
// nothing the serializer checks or writes, and refuses a null one (ADR-1680 decision 6 and ADR-1683).
public class CoseRecipientTests
{
    /// <summary>
    /// A header label from the private use range, which the library gives no meaning.
    /// </summary>
    private const int PrivateHeaderLabel = -65537;

    /// <summary>
    /// The message of the exception that refuses a null collection, which the accessor reports for its value parameter.
    /// </summary>
    private const string NullValueMessage = "Value cannot be null. (Parameter 'value')";

    /// <summary>
    /// Creates the credentials of a recipient whose key distribution algorithm is direct, over the test host's key
    /// factory.
    /// </summary>
    /// <param name="host">The test host that owns the key factory.</param>
    /// <returns>The credentials.</returns>
    private static CoseCredentials Credentials(CoseTestHost host)
    {
        var key = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey);
        return new CoseCredentials(key, CoseAlgorithms.Direct);
    }

    #region UnprotectedHeaders Property Tests

    [Fact]
    public async Task UnprotectedHeaders_WhenSet_HoldsAnImmutableDictionary()
    {
        await using var host = new CoseTestHost();
        var recipient = new CoseRecipient(Credentials(host))
        {
            UnprotectedHeaders = new Dictionary<CoseLabel, CoseValue>
            {
                [PrivateHeaderLabel] = CoseValue.FromTextString("private"),
            },
        };

        Assert.IsType<ImmutableDictionary<CoseLabel, CoseValue>>(recipient.UnprotectedHeaders);
    }

    [Fact]
    public async Task UnprotectedHeaders_WhenNull_ThrowsArgumentNullException()
    {
        await using var host = new CoseTestHost();
        var credentials = Credentials(host);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CoseRecipient(credentials) { UnprotectedHeaders = null! }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion

    #region SenderKey Property Tests

    [Fact]
    public async Task SenderKey_WhenNotSet_IsNull()
    {
        await using var host = new CoseTestHost();
        var recipient = new CoseRecipient(Credentials(host));

        Assert.Null(recipient.SenderKey);
    }

    [Fact]
    public async Task SenderKey_WhenSet_HoldsTheKey()
    {
        await using var host = new CoseTestHost();
        var key = CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y
        );
        var recipient = new CoseRecipient(Credentials(host)) { SenderKey = key };

        Assert.Same(key, recipient.SenderKey);
    }

    #endregion
}
