// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose.Algorithms;
using NCode.Jose.Algorithms;
using NCode.Jwt.SdJwt.Digests;

namespace NCode.Jose.Site.Reference;

/// <summary>
/// The Markdown tables of the algorithms page, each named for the region of the page it
/// fills, computed from the registered algorithms (ADR-1691).
/// </summary>
internal static class AlgorithmTables
{
    private const string CosePackage = "NCode.Cose";

    private static string[] Headings { get; } =
    ["Identifier", "Specification", "Package", "Key type"];

    /// <summary>
    /// Computes every table of the page.
    /// </summary>
    /// <param name="cancellationToken">The token that cancels reading the algorithms.</param>
    /// <returns>Each table's Markdown, by the name of its region.</returns>
    public static async ValueTask<Dictionary<string, string>> CreateAsync(
        CancellationToken cancellationToken
    )
    {
        var eachPackage = await RegisteredAlgorithms.ReadEachPackageAsync(
            cancellationToken
        );
        var all = eachPackage[^1];
        var cose = all.CoseBindings.Select(x => x.Algorithm).ToList();
        var registered = cose.Select(x => x.Identifier).ToHashSet();
        var optIn = RegisteredAlgorithms
            .GetKnownCoseAlgorithms()
            .Where(x => !registered.Contains(x.Identifier))
            .ToList();
        return new(StringComparer.Ordinal)
        {
            ["jws"] = CreateJoseTable(eachPackage, AlgorithmType.DigitalSignature),
            ["jwe-key-management"] = CreateJoseTable(
                eachPackage,
                AlgorithmType.KeyManagement
            ),
            ["jwe-content-encryption"] = CreateJoseTable(
                eachPackage,
                AlgorithmType.AuthenticatedEncryption
            ),
            ["jwe-compression"] = CreateJoseTable(eachPackage, AlgorithmType.Compression),
            ["cose"] = CreateCoseTable(eachPackage, cose),
            ["cose-registered-by-an-application"] = CreateCoseTable(eachPackage, optIn),
            ["sd-jwt"] = CreateSdJwtTable(all),
            ["platform-features"] = PlatformFeatures.CreateTable(all),
            ["not-supported"] = NotSupportedAlgorithms.CreateTable(),
        };
    }

    /// <summary>
    /// Writes the table of the registered JOSE algorithms of one type. The compression
    /// algorithm with an empty identifier is the absence of a <c>zip</c> header, so it has
    /// no row.
    /// </summary>
    /// <param name="eachPackage">The algorithms of each composition of the packages.</param>
    /// <param name="type">The type of the algorithms.</param>
    /// <returns>The table's Markdown.</returns>
    private static string CreateJoseTable(
        RegisteredAlgorithms[] eachPackage,
        AlgorithmType type
    )
    {
        var rows = eachPackage[^1]
            .Algorithms.Where(x => x.Type == type && x.Name.Length > 0)
            .Select(x =>
                new[]
                {
                    $"`{x.Name}`",
                    AlgorithmSpecifications.LinkOf(
                        JoseAlgorithmSpecifications.ByName,
                        x.Name
                    ),
                    AlgorithmCells.PackageOf(eachPackage, x),
                    AlgorithmCells.KeyOf(eachPackage, x),
                }
            );
        return MarkdownTable.Write(Headings, rows);
    }

    /// <summary>
    /// Writes the table of some COSE algorithms, ordered by their class and name, each with
    /// the keys of the algorithm that implements it: a JOSE algorithm, or the COSE package's
    /// own AES-CCM or ChaCha20/Poly1305, which needs no other package.
    /// </summary>
    /// <param name="eachPackage">The algorithms of each composition of the packages.</param>
    /// <param name="algorithms">The COSE algorithms.</param>
    /// <returns>The table's Markdown.</returns>
    private static string CreateCoseTable(
        RegisteredAlgorithms[] eachPackage,
        IEnumerable<CoseAlgorithm> algorithms
    )
    {
        // The first package is NCode.Jose, which owns every algorithm that no other package registers.
        var baseJosePackage = RegisteredAlgorithms.Packages[0].Name;
        var rows = algorithms
            .OrderBy(x => x.Kind)
            .ThenBy(x => x.Name, StringComparer.Ordinal)
            .Select(x =>
            {
                var jose = eachPackage[^1].FindImplementation(x);
                var package = eachPackage[^1].Find(jose.Type, jose.Name) is null
                    ? baseJosePackage
                    : AlgorithmCells.PackageOf(eachPackage, jose);
                var packages =
                    package == baseJosePackage
                        ? CosePackage
                        : $"{CosePackage}, with {package}";
                return new[]
                {
                    $"`{x.Identifier}` {x.Name}",
                    AlgorithmSpecifications.LinkOf(
                        CoseAlgorithmSpecifications.ByIdentifier,
                        x.Identifier
                    ),
                    packages,
                    AlgorithmCells.CoseKeyOf(eachPackage, x, jose),
                };
            });
        return MarkdownTable.Write(Headings, rows);
    }

    /// <summary>
    /// Writes the table of the registered SD-JWT hash algorithms.
    /// </summary>
    /// <param name="all">The algorithms every package registers.</param>
    /// <returns>The table's Markdown.</returns>
    private static string CreateSdJwtTable(RegisteredAlgorithms all)
    {
        var package = typeof(SdJwtDigestAlgorithm).Assembly.GetName().Name;
        var rows = all.Digests.Select(x =>
            new[]
            {
                $"`{x.Name}`",
                AlgorithmSpecifications.LinkOf(AlgorithmSpecifications.SdJwt, x.Name),
                package ?? string.Empty,
                "None",
            }
        );
        return MarkdownTable.Write(Headings, rows);
    }
}
