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
/// <param name="signingCredentials">The function that returns the asymmetric key and signature algorithm that sign the
/// proofs of a request, called once for each request.</param>
internal class DPoPProofHandler(
    IDPoPProofService proofService,
    DPoPNonceStore nonceStore,
    string clientName,
    Func<
        HttpRequestMessage,
        CancellationToken,
        ValueTask<JoseSigningCredentials>
    > signingCredentials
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
    /// Gets the function that returns the asymmetric key and signature algorithm that sign the proofs of a request.
    /// </summary>
    private Func<
        HttpRequestMessage,
        CancellationToken,
        ValueTask<JoseSigningCredentials>
    > SigningCredentials { get; } = signingCredentials;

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

        var credentials = await SigningCredentials(request, cancellationToken)
            .ConfigureAwait(false);
        var key = DPoPNonceKey.Create(ClientName, requestUri);
        var sentNonce = NonceStore.GetNonce(key);

        var response = await SendWithProofAsync(
                request,
                requestUri,
                credentials,
                sentNonce,
                cancellationToken
            )
            .ConfigureAwait(false);

        if (!DPoPNonceHeader.TryRead(response, out var nonce))
        {
            return response;
        }

        NonceStore.SetNonce(key, nonce);

        var isNewNonce = !string.Equals(nonce, sentNonce, StringComparison.Ordinal);
        if (!isNewNonce || !CanSendAgain(request.Content))
        {
            return response;
        }

        var isUseNonce = await IsUseNonceAsync(response, cancellationToken).ConfigureAwait(false);
        if (!isUseNonce)
        {
            return response;
        }

        response.Dispose();

        var retry = await SendWithProofAsync(
                request,
                requestUri,
                credentials,
                nonce,
                cancellationToken
            )
            .ConfigureAwait(false);

        if (DPoPNonceHeader.TryRead(retry, out var nextNonce))
        {
            NonceStore.SetNonce(key, nextNonce);
        }

        return retry;
    }

    /// <summary>
    /// Determines whether the request's body can be sent a second time.
    /// </summary>
    /// <param name="content">The body of the request, or <see langword="null"/> when it has none.</param>
    /// <returns><see langword="true"/> when the body is held in memory; otherwise, <see langword="false"/>.</returns>
    private static bool CanSendAgain(HttpContent? content) =>
        content is null or ByteArrayContent or ReadOnlyMemoryContent;

    /// <summary>
    /// Determines whether a response refuses the request for want of a nonce, by its challenge or its error body.
    /// </summary>
    /// <param name="response">The response to read; it is disposed when reading its body fails.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns><see langword="true"/> when the response asks for a nonce; otherwise, <see langword="false"/>.</returns>
    private static async ValueTask<bool> IsUseNonceAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await UseNonceChallenge
                .IsUseNonceAsync(response, cancellationToken)
                .ConfigureAwait(false);
        }
        catch
        {
            response.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Signs a fresh proof, puts it in the request's <c>DPoP</c> header in place of any other, and sends the request.
    /// </summary>
    /// <param name="request">The request to send.</param>
    /// <param name="requestUri">The absolute URI of the request.</param>
    /// <param name="credentials">The asymmetric key and signature algorithm that sign the proof.</param>
    /// <param name="nonce">The nonce to put in the proof, or <see langword="null"/> for none.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The response of the inner handler.</returns>
    private async ValueTask<HttpResponseMessage> SendWithProofAsync(
        HttpRequestMessage request,
        Uri requestUri,
        JoseSigningCredentials credentials,
        string? nonce,
        CancellationToken cancellationToken
    )
    {
        var httpMethod = request.Method.Method;
        var httpUri = requestUri.AbsoluteUri;
        var accessToken = GetAccessToken(request);
        var creationParameters = new DPoPProofCreationParameters
        {
            SigningCredentials = credentials,
            HttpMethod = httpMethod,
            HttpUri = httpUri,
            AccessToken = accessToken,
            Nonce = nonce,
        };

        var proof = await ProofService
            .CreateProofAsync(creationParameters, cancellationToken)
            .ConfigureAwait(false);

        request.Headers.Remove(DPoPHttpNames.ProofHeader);
        request.Headers.TryAddWithoutValidation(DPoPHttpNames.ProofHeader, proof);

        return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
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
