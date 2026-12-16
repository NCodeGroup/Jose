// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Issuance;
using NCode.Jwt.Profiles;
using NCode.Jwt.Validation;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.AotSmoke;

/// <summary>
/// Creates a request object signed with ES256 and encrypted with ECDH-ES and A256GCM, validates it under the request
/// object profile, then creates an authorization response signed with ES256 and validates it under the authorization
/// response profile.
/// </summary>
// See ADR-1647.
internal static class AuthorizationRoundTrip
{
    private const string ClientId = "s6BhdRkqt3";
    private const string ServerIssuer = "https://server.example.com";
    private const string RedirectUri = "https://client.example.org/cb";
    private const string State = "af0ifjsldkj";
    private const string Code = "SplxlOBeZQQYbYS6WxSbIA";

    /// <summary>
    /// Creates and validates the request object and the authorization response.
    /// </summary>
    /// <param name="services">The services that hold the JWT issuer and validator, the key factory and the
    /// algorithms.</param>
    /// <param name="cancellationToken">The token that cancels the round trip.</param>
    /// <returns><see langword="true"/> when the request object and the authorization response validate, the request
    /// object's <c>redirect_uri</c> is the one sent, and the <c>code</c> and the <c>state</c> are the ones the
    /// response carries; otherwise, <see langword="false"/>.</returns>
    public static async ValueTask<bool> RunAsync(
        IServiceProvider services,
        CancellationToken cancellationToken
    )
    {
        var jwtIssuer = services.GetRequiredService<IJwtIssuer>();
        var validator = services.GetRequiredService<IJwtValidator>();
        var keyFactory = services.GetRequiredService<ISecretKeyFactory>();
        var algorithms = services.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        if (
            !algorithms.TryGetSignatureAlgorithm("ES256", out var es256)
            || !algorithms.TryGetKeyManagementAlgorithm("ECDH-ES", out var ecdhEs)
            || !algorithms.TryGetAuthenticatedEncryptionAlgorithm("A256GCM", out var a256Gcm)
        )
            return false;

        using var clientEcdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var serverEcdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var serverEcdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var clientMetadata = new KeyMetadata { KeyId = "client-key" };
        var serverMetadata = new KeyMetadata { KeyId = "server-key" };
        var encryptionMetadata = new KeyMetadata { KeyId = "server-encryption-key" };
        var clientPrivateKey = keyFactory.CreateEcc(clientMetadata, clientEcdsa);
        var clientPublicKey = keyFactory.CreateEccPublicKey(clientMetadata, clientEcdsa);
        var serverPrivateKey = keyFactory.CreateEcc(serverMetadata, serverEcdsa);
        var serverPublicKey = keyFactory.CreateEccPublicKey(serverMetadata, serverEcdsa);
        var encryptionPrivateKey = keyFactory.CreateEcc(encryptionMetadata, serverEcdh);
        var encryptionPublicKey = keyFactory.CreateEccPublicKey(encryptionMetadata, serverEcdh);
        var now = TimeProvider.System.GetUtcNow();

        var requestObjectBuilder = new RequestObjectBuilder(
            new JoseSigningCredentials(clientPrivateKey, es256),
            ClientId,
            ServerIssuer,
            now,
            new Dictionary<string, object>
            {
                [AuthorizationParameterNames.ResponseType] = "code",
                [AuthorizationParameterNames.RedirectUri] = RedirectUri,
                [AuthorizationParameterNames.State] = State,
            }
        )
        {
            EncryptionCredentials = new JoseEncryptionCredentials(
                encryptionPublicKey,
                ecdhEs,
                a256Gcm
            ),
        };
        var requestObject = await jwtIssuer.IssueAsync(
            requestObjectBuilder.Build(),
            cancellationToken
        );
        var requestObjectResult = await validator.ValidateAsync(
            requestObject,
            new JwtValidationParameters
            {
                ValidSignatureAlgorithms = ["ES256"],
                ValidKeyManagementAlgorithms = ["ECDH-ES"],
                ValidContentEncryptionAlgorithms = ["A256GCM"],
            }
                .UseValidationKeys([clientPublicKey])
                .UseDecryptionKeys([encryptionPrivateKey])
                .ValidateRequestObject(ClientId, ServerIssuer),
            cancellationToken
        );
        if (
            !requestObjectResult.IsValid
            || requestObjectResult.DecodedJwt is not { } decodedRequestObject
            || decodedRequestObject.GetRedirectUri() != RedirectUri
        )
            return false;

        var responseBuilder = new AuthorizationResponseBuilder(
            new JoseSigningCredentials(serverPrivateKey, es256),
            ServerIssuer,
            ClientId,
            now,
            new Dictionary<string, object>
            {
                [AuthorizationParameterNames.Code] = Code,
                [AuthorizationParameterNames.State] = State,
            }
        );
        var response = await jwtIssuer.IssueAsync(responseBuilder.Build(), cancellationToken);
        var responseResult = await validator.ValidateAsync(
            response,
            new JwtValidationParameters { ValidSignatureAlgorithms = ["ES256"] }
                .UseValidationKeys([serverPublicKey])
                .ValidateAuthorizationResponse(ServerIssuer, ClientId),
            cancellationToken
        );
        return responseResult.IsValid
            && responseResult.DecodedJwt is { } decodedResponse
            && decodedResponse.GetCode() == Code
            && decodedResponse.GetState() == State;
    }
}
