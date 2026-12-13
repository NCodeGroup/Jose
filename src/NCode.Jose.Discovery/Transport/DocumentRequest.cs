// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Discovery.Transport;

/// <summary>
/// Describes one fetch of a remote document.
/// </summary>
/// <param name="Address">The address of the document.</param>
/// <param name="AllowPrivateNetwork">
/// <see langword="true"/> to fetch through the client that also reaches loopback and private addresses.
/// </param>
/// <param name="MediaTypes">The media types to ask for and to accept.</param>
/// <param name="ETag">The entity tag of the copy the caller holds, or <see langword="null"/> for none.</param>
internal readonly record struct DocumentRequest(
    Uri Address,
    bool AllowPrivateNetwork,
    IReadOnlyList<string> MediaTypes,
    string? ETag
);
