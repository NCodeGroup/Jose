// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Jose.Site.Reference;

/// <summary>
/// The platform features that some algorithms need, which their packages register only
/// where the platform's cryptography has the feature, and the table of them on the
/// algorithms page (ADR-1690).
/// </summary>
internal static class PlatformFeatures
{
    /// <summary>
    /// Gets each platform feature: its name, which key types need it and where it is
    /// available, as ADR-1118 decision 5 and ADR-1392 decision 8 say.
    /// </summary>
    public static Feature[] Features { get; } =
    [
        new(
            "ML-DSA",
            static keyType => keyType.KeyClrType == typeof(AkpSecretKey),
            "Where .NET's `MLDsa.IsSupported` is true: OpenSSL 3.5 or later, or a recent "
                + "Windows 11"
        ),
        new(
            "secp256k1",
            static keyType => keyType.Curves.Any(curve => curve.Name == "secp256k1"),
            "Where the platform's ECDSA supports the curve: OpenSSL on Linux and CNG on "
                + "Windows, but not macOS"
        ),
    ];

    /// <summary>
    /// Writes the table of the platform features, each with the JOSE algorithms that need
    /// it and, on a line of its own, the COSE algorithms.
    /// </summary>
    /// <param name="all">The algorithms every package registers.</param>
    /// <returns>The table's Markdown.</returns>
    public static string CreateTable(RegisteredAlgorithms all)
    {
        var rows = Features.Select(feature =>
        {
            var jose = all
                .Algorithms.OfType<KeyedAlgorithm>()
                .Where(x => x.KeyTypes.Any(feature.Needs))
                .ToList();
            Assert.NotEmpty(jose);
            var cose = all
                .CoseBindings.Where(x => jose.Exists(j => j.Code == x.JoseAlgorithm.Code))
                .Select(x => x.Algorithm)
                .OrderBy(x => x.Kind)
                .ThenBy(x => x.Name, StringComparer.Ordinal)
                .Select(x => $"`{x.Identifier}`");
            var joseCodes = string.Join(", ", jose.Select(x => $"`{x.Code}`"));
            var algorithms = $"{joseCodes}<br />COSE {string.Join(", ", cose)}";
            return new[] { feature.Name, algorithms, feature.AvailableOn };
        });
        return MarkdownTable.Write(["Feature", "Algorithms", "Available on"], rows);
    }

    /// <summary>
    /// A platform feature that some algorithms need.
    /// </summary>
    /// <param name="Name">The feature's name.</param>
    /// <param name="Needs">Whether keys of a key type need the feature.</param>
    /// <param name="AvailableOn">Where the feature is available.</param>
    internal sealed record Feature(
        string Name,
        Func<AlgorithmKeyType, bool> Needs,
        string AvailableOn
    );
}
