// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cose.Keys;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.AotSmoke;

/// <summary>
/// Signs content as a COSE_Sign1 with ES256, writes the verification key as a COSE_Key and reads it back, and
/// verifies the message with the key read.
/// </summary>
// See ADR-1647.
internal static class CoseRoundTrip
{
    /// <summary>
    /// Signs and verifies the COSE message.
    /// </summary>
    /// <param name="services">The services that hold the COSE serializer, the COSE_Key converter and the key
    /// factory.</param>
    /// <param name="cancellationToken">The token that cancels the round trip.</param>
    /// <returns><see langword="true"/> when the message verifies and its content is the signed one; otherwise,
    /// <see langword="false"/>.</returns>
    public static async ValueTask<bool> RunAsync(
        IServiceProvider services,
        CancellationToken cancellationToken
    )
    {
        var serializer = services.GetRequiredService<ICoseSerializer>();
        var keyConverter = services.GetRequiredService<ICoseKeyConverter>();
        var keyFactory = services.GetRequiredService<ISecretKeyFactory>();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signingKey = keyFactory.CreateEcc(new KeyMetadata { KeyId = "ec-cose" }, ecdsa);
        var publicKey = keyFactory.CreateEccPublicKey(new KeyMetadata { KeyId = "ec-cose" }, ecdsa);
        var verificationKey = keyConverter.ReadPublicKey(keyConverter.WritePublicKey(publicKey));

        var content = "Hello"u8.ToArray();
        var message = await serializer.EncodeSign1Async(
            content,
            new CoseCredentials(signingKey, CoseAlgorithms.Es256),
            new CoseEncodingOptions(),
            cancellationToken
        );
        var verified = serializer.Verify(
            message,
            new CoseVerificationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                Keys = [verificationKey],
            }
        );

        return verified.MessageType == CoseMessageType.Sign1
            && verified.Content.Span.SequenceEqual(content);
    }
}
