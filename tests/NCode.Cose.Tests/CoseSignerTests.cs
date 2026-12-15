// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using NCode.Cose.Algorithms;

namespace NCode.Cose.Tests;

// The signer copies each header bucket when it is set, so a change to the caller's dictionary afterwards changes
// nothing the serializer checks or writes, and refuses a null one (ADR-1680 decision 6 and ADR-1682).
public class CoseSignerTests
{
    private const int PrivateHeaderLabel = -65537;
    private const string NullValueMessage = "Value cannot be null. (Parameter 'value')";

    private static CoseCredentials Credentials(CoseTestHost host) =>
        new(
            CoseTestKeys.CreateEcP256(
                host.KeyFactory,
                CoseTestKeys.EcP256X,
                CoseTestKeys.EcP256Y,
                CoseTestKeys.EcP256D
            ),
            CoseAlgorithms.Es256
        );

    private static Dictionary<CoseLabel, CoseValue> Headers() =>
        new() { [PrivateHeaderLabel] = CoseValue.FromTextString("private") };

    #region ProtectedHeaders Property Tests

    [Fact]
    public async Task ProtectedHeaders_WhenSet_HoldsAnImmutableDictionary()
    {
        await using var host = new CoseTestHost();
        var signer = new CoseSigner(Credentials(host)) { ProtectedHeaders = Headers() };

        Assert.IsType<ImmutableDictionary<CoseLabel, CoseValue>>(signer.ProtectedHeaders);
    }

    [Fact]
    public async Task ProtectedHeaders_WhenNull_ThrowsArgumentNullException()
    {
        await using var host = new CoseTestHost();
        var credentials = Credentials(host);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CoseSigner(credentials) { ProtectedHeaders = null! }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion

    #region UnprotectedHeaders Property Tests

    [Fact]
    public async Task UnprotectedHeaders_WhenSet_HoldsAnImmutableDictionary()
    {
        await using var host = new CoseTestHost();
        var signer = new CoseSigner(Credentials(host)) { UnprotectedHeaders = Headers() };

        Assert.IsType<ImmutableDictionary<CoseLabel, CoseValue>>(signer.UnprotectedHeaders);
    }

    [Fact]
    public async Task UnprotectedHeaders_WhenNull_ThrowsArgumentNullException()
    {
        await using var host = new CoseTestHost();
        var credentials = Credentials(host);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CoseSigner(credentials) { UnprotectedHeaders = null! }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion
}
