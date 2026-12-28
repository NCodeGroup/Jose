// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Text;
using JetBrains.Annotations;
using NCode.Buffers;
using NCode.Jose.StatusLists;
using NCode.Jwt.Profiles;
using NCode.Jwt.Validation;

namespace NCode.Jwt.SdJwt.Verification;

/// <summary>
/// Resolves a credential's status from a Token Status List in its JWT form (draft-ietf-oauth-status-list-21): it gets
/// the status list token from the <see cref="Resolver"/> the caller supplies, such as the HTTP resolver of
/// <c>NCode.Jose.Discovery</c>, reads it through <see cref="IJwtStatusListTokenReader"/> under
/// <see cref="StatusListTokenParameters"/>, so it counts only when it verifies and its <c>sub</c> equals the
/// reference's <c>uri</c>, and answers the status at the reference's index.
/// </summary>
/// <seealso href="/guides/sd-jwt/"/>
// See ADR-1732 decision 3.
[PublicAPI]
[Experimental("NCJEXP0002")]
public sealed class SdJwtStatusListResolver : ISdJwtStatusResolver
{
    /// <summary>
    /// Initializes a new instance of the <see cref="SdJwtStatusListResolver"/> class.
    /// </summary>
    /// <param name="resolver">The resolver that fetches a status list token by its URI.</param>
    /// <param name="reader">The reader that validates and reads a status list token.</param>
    /// <param name="statusListTokenParameters">The validation parameters under which a status list token is read:
    /// its keys, signature algorithms and issuers, with the status list token profile applied
    /// (<c>ValidateStatusListToken</c>).</param>
    /// <exception cref="ArgumentNullException"><paramref name="resolver"/>, <paramref name="reader"/> or
    /// <paramref name="statusListTokenParameters"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="statusListTokenParameters"/> has no
    /// <see cref="StatusListTokenRequirement"/>, or holds a <see cref="TokenStatusRequirement"/> itself.</exception>
    public SdJwtStatusListResolver(
        IStatusListTokenResolver resolver,
        IJwtStatusListTokenReader reader,
        JwtValidationParameters statusListTokenParameters
    )
    {
        ArgumentNullException.ThrowIfNull(resolver);
        ArgumentNullException.ThrowIfNull(reader);
        ArgumentNullException.ThrowIfNull(statusListTokenParameters);

        var hasProfile = false;
        var checksStatus = false;
        foreach (var requirement in statusListTokenParameters.Requirements)
        {
            hasProfile |= requirement is StatusListTokenRequirement;
            checksStatus |= requirement is TokenStatusRequirement;
        }

        if (!hasProfile)
        {
            throw new ArgumentException(
                "Apply ValidateStatusListToken to the parameters of the status list token.",
                nameof(statusListTokenParameters)
            );
        }

        if (checksStatus)
        {
            throw new ArgumentException(
                "The parameters of the status list token must not check a status themselves.",
                nameof(statusListTokenParameters)
            );
        }

        Resolver = resolver;
        Reader = reader;
        StatusListTokenParameters = statusListTokenParameters;
    }

    /// <summary>
    /// Gets the resolver that fetches a status list token by its URI.
    /// </summary>
    public IStatusListTokenResolver Resolver { get; }

    /// <summary>
    /// Gets the reader that validates and reads a status list token.
    /// </summary>
    private IJwtStatusListTokenReader Reader { get; }

    /// <summary>
    /// Gets the validation parameters under which a status list token is read.
    /// </summary>
    public JwtValidationParameters StatusListTokenParameters { get; }

    /// <summary>
    /// Gets the most bytes a status list may hold after decompression. The default is
    /// <see cref="TokenStatusList.DefaultMaxDecompressedSizeBytes"/>.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is less than 1.</exception>
    public int MaxDecompressedSizeBytes
    {
        get;
        init
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, 1);
            field = value;
        }
    } = TokenStatusList.DefaultMaxDecompressedSizeBytes;

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">The resolver answered an empty status list token.</exception>
    public async ValueTask<byte> ResolveStatusAsync(
        StatusListReference reference,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(reference);

        var answer = await Resolver
            .ResolveAsync(reference.Uri, StatusListToken.JwtMediaType, cancellationToken)
            .ConfigureAwait(false);
        if (answer.IsEmpty)
            throw new InvalidOperationException(
                "The resolver answered an empty status list token."
            );

        string token;
        try
        {
            token = SecureEncoding.UTF8.GetString(answer.Span);
        }
        catch (DecoderFallbackException exception)
        {
            throw new StatusListException("The status list token is not UTF-8.", exception)
            {
                FailureCode = StatusListFailureCodes.InvalidStatusList,
            };
        }

        var statusListToken = await Reader
            .ReadAsync(
                token,
                reference.Uri,
                StatusListTokenParameters,
                MaxDecompressedSizeBytes,
                cancellationToken
            )
            .ConfigureAwait(false);
        return statusListToken.StatusList.GetStatus(reference.Index);
    }
}
