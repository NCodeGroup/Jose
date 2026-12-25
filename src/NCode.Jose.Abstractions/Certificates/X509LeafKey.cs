// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using JetBrains.Annotations;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Certificates;

/// <summary>
/// Creates the key of an end-entity certificate that a sender supplied, such as the first certificate of a JOSE
/// <c>x5c</c> or a COSE <c>x5chain</c> header parameter, and reports a certificate whose key cannot be read as a
/// failure, not as an exception, so each caller throws its own. It builds no chain: a caller builds the chain first.
/// </summary>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
// One implementation serves the COSE x5chain and the JWT x5c resolvers, as X509AnchoredChain does. See ADR-1668.
[PublicAPI]
public static class X509LeafKey
{
    /// <summary>
    /// Tries to create the key of an end-entity certificate, with empty metadata.
    /// </summary>
    /// <param name="keyFactory">The factory that builds the key.</param>
    /// <param name="leaf">The end-entity certificate.</param>
    /// <param name="key">The key, when this method returns <see langword="true"/>.</param>
    /// <param name="exception">The exception that the factory threw, when this method returns
    /// <see langword="false"/>: an <see cref="ArgumentException"/>, a <see cref="CryptographicException"/> or a
    /// <see cref="NotSupportedException"/>.</param>
    /// <returns><see langword="true"/> when the key was created; <see langword="false"/> when the certificate's key
    /// cannot be read.</returns>
    public static bool TryCreate(
        ISecretKeyFactory keyFactory,
        X509Certificate2 leaf,
        [NotNullWhen(true)] out SecretKey? key,
        [NotNullWhen(false)] out Exception? exception
    )
    {
        ArgumentNullException.ThrowIfNull(keyFactory);
        ArgumentNullException.ThrowIfNull(leaf);

        var metadata = new KeyMetadata();
        try
        {
            key = keyFactory.Create(metadata, leaf);
            exception = null;
            return true;
        }
        catch (Exception caught)
            when (caught is ArgumentException or CryptographicException or NotSupportedException)
        {
            key = null;
            exception = caught;
            return false;
        }
    }
}
