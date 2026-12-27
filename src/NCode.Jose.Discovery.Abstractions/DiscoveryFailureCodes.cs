// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Discovery;

/// <summary>
/// The known codes of a remote document failure. Carried on <see cref="DiscoveryException.FailureCode"/> so a caller
/// can tell why a key set could not be fetched without matching on the text of the failure message.
/// </summary>
/// <remarks>
/// The codes are an open vocabulary and are compared ordinally.
/// </remarks>
/// <seealso href="/guides/fetch-a-remote-key-set/"/>
[PublicAPI]
public static class DiscoveryFailureCodes
{
    /// <summary>
    /// No answer arrived within the timeouts and retries, or the final status was not an acceptable one; this is the
    /// default code.
    /// </summary>
    public const string FetchFailed = "fetch_failed";

    /// <summary>
    /// The address is not an absolute <c>https</c> address, or an <c>http</c> address on a loopback host that its
    /// source allows, has user information or a fragment, or its host resolves only to refused addresses.
    /// </summary>
    public const string AddressRefused = "address_refused";

    /// <summary>
    /// The server answered with a redirect that is not followed: any redirect of a key set or metadata fetch, and, for
    /// a status list token, one past the limit or to an address that is not an absolute <c>https</c> address without
    /// user information or a fragment.
    /// </summary>
    public const string RedirectRefused = "redirect_refused";

    /// <summary>
    /// The body of the answer is larger than the cap.
    /// </summary>
    public const string ResponseTooLarge = "response_too_large";

    /// <summary>
    /// The content type or the <c>charset</c> of the answer is not accepted.
    /// </summary>
    public const string ContentTypeRefused = "content_type_refused";

    /// <summary>
    /// The body is not a valid document: not a JSON object, a duplicate member, a missing or mistyped member, or a
    /// missing address where keys are needed, or a status list token that is empty or already past its <c>exp</c>.
    /// </summary>
    public const string DocumentInvalid = "document_invalid";

    /// <summary>
    /// The key set carries a private member.
    /// </summary>
    public const string PrivateKeyRefused = "private_key_refused";

    /// <summary>
    /// The <c>issuer</c> of the document is not the one requested.
    /// </summary>
    public const string IssuerMismatch = "issuer_mismatch";
}
