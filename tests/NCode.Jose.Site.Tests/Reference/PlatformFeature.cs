// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Algorithms;

namespace NCode.Jose.Site.Reference;

/// <summary>
/// A platform feature that some algorithms need.
/// </summary>
/// <param name="Name">The feature's name.</param>
/// <param name="Needs">Whether keys of a key type need the feature.</param>
/// <param name="AvailableOn">Where the feature is available.</param>
internal sealed record PlatformFeature(
    string Name,
    Func<AlgorithmKeyType, bool> Needs,
    string AvailableOn
);
