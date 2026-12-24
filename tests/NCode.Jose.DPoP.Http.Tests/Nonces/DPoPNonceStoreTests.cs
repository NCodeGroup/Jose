// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.DPoP.Http.Nonces;

namespace NCode.Jose.DPoP.Http.Tests.Nonces;

/// <summary>
/// Provides unit tests for the <see cref="DPoPNonceStore"/> class.
/// </summary>
public class DPoPNonceStoreTests
{
    /// <summary>
    /// Creates the key of a client and a port on one host.
    /// </summary>
    private static DPoPNonceKey Key(string clientName, int port) =>
        new(clientName, $"https://api.example:{port}");

    #region GetNonce Tests

    [Fact]
    public void GetNonce_WhenNoneIsHeld_ReturnsNull()
    {
        var store = new DPoPNonceStore();

        Assert.Null(store.GetNonce(Key("orders", 443)));
    }

    [Fact]
    public void GetNonce_WhenAnotherClientOrOriginHoldsOne_ReturnsNull()
    {
        var store = new DPoPNonceStore();
        store.SetNonce(Key("orders", 443), "nonce");

        Assert.Null(store.GetNonce(Key("billing", 443)));
        Assert.Null(store.GetNonce(Key("orders", 8443)));
    }

    #endregion

    #region SetNonce Tests

    [Fact]
    public void SetNonce_WhenCalledTwice_KeepsTheLastNonce()
    {
        var store = new DPoPNonceStore();
        var key = Key("orders", 443);

        store.SetNonce(key, "first");
        store.SetNonce(key, "second");

        Assert.Equal("second", store.GetNonce(key));
        Assert.Equal(1, store.Count);
    }

    [Fact]
    public void SetNonce_WhenANewKeyFillsTheLastPlace_KeepsTheOthers()
    {
        var store = new DPoPNonceStore();
        for (var port = 1; port < DPoPNonceStore.Capacity; ++port)
        {
            store.SetNonce(Key("orders", port), "nonce");
        }

        store.SetNonce(Key("orders", 0), "last");

        Assert.Equal(DPoPNonceStore.Capacity, store.Count);
        Assert.Equal("nonce", store.GetNonce(Key("orders", 1)));
    }

    [Fact]
    public void SetNonce_WhenANewKeyFindsTheStoreFull_EmptiesItFirst()
    {
        var store = new DPoPNonceStore();
        for (var port = 1; port <= DPoPNonceStore.Capacity; ++port)
        {
            store.SetNonce(Key("orders", port), "nonce");
        }

        store.SetNonce(Key("orders", 0), "nonce");

        Assert.Equal(1, store.Count);
        Assert.Null(store.GetNonce(Key("orders", 1)));
    }

    [Fact]
    public void SetNonce_WhenAHeldKeyFindsTheStoreFull_KeepsTheOthers()
    {
        var store = new DPoPNonceStore();
        for (var port = 1; port <= DPoPNonceStore.Capacity; ++port)
        {
            store.SetNonce(Key("orders", port), "nonce");
        }

        store.SetNonce(Key("orders", 1), "newer");

        Assert.Equal(DPoPNonceStore.Capacity, store.Count);
        Assert.Equal("newer", store.GetNonce(Key("orders", 1)));
    }

    #endregion

    #region SetNonce Argument Tests

    [Theory]
    [InlineData("")]
    [InlineData("has space")]
    [InlineData("quote\"")]
    public void SetNonce_WhenTheValueIsNotANonce_Throws(string nonce)
    {
        var store = new DPoPNonceStore();

        var exception = Assert.Throws<ArgumentException>(() =>
            store.SetNonce(Key("orders", 443), nonce)
        );

        Assert.Equal("nonce", exception.ParamName);
    }

    #endregion
}
