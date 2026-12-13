// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Credentials;
using NCode.Jose.DPoP.Http.Nonces;
using NCode.Jose.DPoP.Http.Protocol;

namespace NCode.Jose.DPoP.Http.Handlers;

// RFC 9449 §7.1, §7.3, §8 and §9; see ADR-1633 decisions 4 to 8.
/// <summary>
/// Signs a fresh DPoP proof for each request a client sends and keeps the last nonce each origin supplies.
/// </summary>
/// <param name="proofService">The service that signs the proofs.</param>
/// <param name="nonceStore">The store of the nonces the servers supplied.</param>
/// <param name="clientName">The name of the client the handler is added to.</param>
/// <param name="signingCredentials">The asymmetric key and signature algorithm that sign the proofs.</param>
internal class DPoPProofHandler(
    IDPoPProofService proofService,
    DPoPNonceStore nonceStore,
    string clientName,
    JoseSigningCredentials signingCredentials
) : DelegatingHandler
{
    /// <summary>
    /// Gets the service that signs the proofs.
    /// </summary>
    private IDPoPProofService ProofService { get; } = proofService;

    /// <summary>
    /// Gets the store of the nonces the servers supplied.
    /// </summary>
    private DPoPNonceStore NonceStore { get; } = nonceStore;

    /// <summary>
    /// Gets the name of the client the handler is added to.
    /// </summary>
    private string ClientName { get; } = clientName;

    /// <summary>
    /// Gets the asymmetric key and signature algorithm that sign the proofs.
    /// </summary>
    private JoseSigningCredentials SigningCredentials { get; } = signingCredentials;

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">The request has no absolute URI.</exception>
    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken
    )
    {
        var requestUri = request.RequestUri;
        if (requestUri is not { IsAbsoluteUri: true })
        {
            throw new InvalidOperationException("A DPoP proof needs the request's absolute URI.");
        }

        var key = DPoPNonceKey.Create(ClientName, requestUri);
        var sentNonce = NonceStore.GetNonce(key);

        var response = await SendWithProofAsync(request, requestUri, sentNonce, cancellationToken);

        if (DPoPNonceHeader.TryRead(response, out var nonce))
        {
            NonceStore.SetNonce(key, nonce);
        }

        return response;
    }

    /// <summary>
    /// Signs a fresh proof, puts it in the request's <c>DPoP</c> header in place of any other, and sends the request.
    /// </summary>
    /// <param name="request">The request to send.</param>
    /// <param name="requestUri">The absolute URI of the request.</param>
    /// <param name="nonce">The nonce to put in the proof, or <see langword="null"/> for none.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The response of the inner handler.</returns>
    private async ValueTask<HttpResponseMessage> SendWithProofAsync(
        HttpRequestMessage request,
        Uri requestUri,
        string? nonce,
        CancellationToken cancellationToken
    )
    {
        var httpMethod = request.Method.Method;
        var httpUri = requestUri.AbsoluteUri;
        var accessToken = GetAccessToken(request);
        var options = new DPoPProofCreationOptions
        {
            SigningCredentials = SigningCredentials,
            HttpMethod = httpMethod,
            HttpUri = httpUri,
            AccessToken = accessToken,
            Nonce = nonce,
        };

        var proof = await ProofService.CreateProofAsync(options, cancellationToken);

        request.Headers.Remove(DPoPHttpNames.ProofHeader);
        request.Headers.TryAddWithoutValidation(DPoPHttpNames.ProofHeader, proof);

        return await base.SendAsync(request, cancellationToken);
    }

    /// <summary>
    /// Gets the access token that the request's <c>Authorization</c> header sends with the <c>DPoP</c> scheme.
    /// </summary>
    /// <param name="request">The request to read.</param>
    /// <returns>The access token, or <see langword="null"/> when the scheme is not <c>DPoP</c> or it has none.</returns>
    private static string? GetAccessToken(HttpRequestMessage request)
    {
        var authorization = request.Headers.Authorization;
        if (
            authorization is null
            || !string.Equals(
                authorization.Scheme,
                DPoPHttpNames.Scheme,
                StringComparison.OrdinalIgnoreCase
            )
            || string.IsNullOrEmpty(authorization.Parameter)
        )
        {
            return null;
        }

        return authorization.Parameter;
    }
}
