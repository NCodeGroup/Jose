// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.DPoP.Http.Nonces;

// RFC 6454 §4 and RFC 9449 §9; see ADR-1633 decision 5 and ADR-1717.
/// <summary>
/// Identifies the nonce a server last gave to a named client: the client's name and the origin of the server. A
/// client that signs its own proofs keys a <see cref="DPoPNonceStore"/> with it.
/// </summary>
/// <param name="ClientName">The name of the client.</param>
/// <param name="Origin">The origin, as <c>scheme://host:port</c> with the port always written.</param>
/// <seealso href="/guides/send-dpop-proofs/"/>
[PublicAPI]
public readonly record struct DPoPNonceKey(string ClientName, string Origin)
{
    /// <summary>
    /// Creates the key of a client and the origin of a request.
    /// </summary>
    /// <param name="clientName">The name of the client.</param>
    /// <param name="requestUri">The absolute URI of the request.</param>
    /// <returns>The key, with the scheme, host and port of the URI as its origin.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="clientName"/> or <paramref name="requestUri"/> is
    /// <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="requestUri"/> is not absolute.</exception>
    public static DPoPNonceKey Create(string clientName, Uri requestUri)
    {
        ArgumentNullException.ThrowIfNull(clientName);
        ArgumentNullException.ThrowIfNull(requestUri);
        if (!requestUri.IsAbsoluteUri)
        {
            throw new ArgumentException("The request URI must be absolute.", nameof(requestUri));
        }

        var origin = requestUri.GetComponents(
            UriComponents.Scheme | UriComponents.Host | UriComponents.StrongPort,
            UriFormat.UriEscaped
        );
        return new DPoPNonceKey(clientName, origin);
    }
}
