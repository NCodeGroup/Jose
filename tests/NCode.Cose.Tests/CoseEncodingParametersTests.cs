// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;

namespace NCode.Cose.Tests;

// The parameters copy each header bucket when it is set, so a change to the caller's dictionary afterwards changes
// nothing the serializer checks or writes, and refuse a null one (ADR-1680 decision 6 and ADR-1683).
public class CoseEncodingParametersTests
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
    /// Creates a header dictionary that holds one private header.
    /// </summary>
    /// <returns>The dictionary.</returns>
    private static Dictionary<CoseLabel, CoseValue> Headers() =>
        new() { [PrivateHeaderLabel] = CoseValue.FromTextString("private") };

    #region ProtectedHeaders Property Tests

    [Fact]
    public void ProtectedHeaders_WhenTheCallersDictionaryChanges_KeepsTheHeadersItWasGiven()
    {
        var headers = Headers();
        var parameters = new CoseEncodingParameters { ProtectedHeaders = headers };

        headers[CoseHeaderLabels.Algorithm] = CoseValue.FromInt64(-7);

        var header = Assert.Single(parameters.ProtectedHeaders);
        Assert.Equal(new CoseLabel(PrivateHeaderLabel), header.Key);
    }

    [Fact]
    public void ProtectedHeaders_WhenSet_HoldsAnImmutableDictionary()
    {
        var parameters = new CoseEncodingParameters { ProtectedHeaders = Headers() };

        Assert.IsType<ImmutableDictionary<CoseLabel, CoseValue>>(parameters.ProtectedHeaders);
    }

    [Fact]
    public void ProtectedHeaders_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CoseEncodingParameters { ProtectedHeaders = null! }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion

    #region UnprotectedHeaders Property Tests

    [Fact]
    public void UnprotectedHeaders_WhenSet_HoldsAnImmutableDictionary()
    {
        var parameters = new CoseEncodingParameters { UnprotectedHeaders = Headers() };

        Assert.IsType<ImmutableDictionary<CoseLabel, CoseValue>>(parameters.UnprotectedHeaders);
    }

    [Fact]
    public void UnprotectedHeaders_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CoseEncodingParameters { UnprotectedHeaders = null! }
        );

        Assert.Equal("value", exception.ParamName);
        Assert.Equal(NullValueMessage, exception.Message);
    }

    #endregion
}
