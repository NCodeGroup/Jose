// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using NCode.Cose.Algorithms;

namespace NCode.Cose.Tests;

// The signer copies each header bucket when it is set, so a change to the caller's dictionary afterwards changes
// nothing the serializer checks or writes, and refuses a null one (ADR-1680 decision 6 and ADR-1683).
public class CoseSignerTests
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
    /// Creates the ES256 credentials of a signer over the test host's key factory.
    /// </summary>
    /// <param name="host">The test host that owns the key factory.</param>
    /// <returns>The credentials.</returns>
    private static CoseCredentials Credentials(CoseTestHost host)
    {
        var key = CoseTestKeys.CreateEcP256(
            host.KeyFactory,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y,
            CoseTestKeys.EcP256D
        );
        return new CoseCredentials(key, CoseAlgorithms.Es256);
    }

    /// <summary>
    /// Creates a header dictionary that holds one private header.
    /// </summary>
    /// <returns>The dictionary.</returns>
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
