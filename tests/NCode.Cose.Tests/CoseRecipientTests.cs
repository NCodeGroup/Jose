// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using NCode.Cose.Algorithms;

namespace NCode.Cose.Tests;

// The recipient copies its header bucket when it is set, so a change to the caller's dictionary afterwards changes
// nothing the serializer checks or writes, and refuses a null one (ADR-1680 decision 6 and ADR-1683).
public class CoseRecipientTests
{
    private const int PrivateHeaderLabel = -65537;
    private const string NullValueMessage = "Value cannot be null. (Parameter 'value')";

    private static CoseCredentials Credentials(CoseTestHost host) =>
        new(
            CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey),
            CoseAlgorithms.Direct
        );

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
}
