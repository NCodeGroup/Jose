// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Algorithms;

namespace NCode.Jose.Site.Reference;

/// <summary>
/// The JOSE and COSE algorithms that the packages leave out on purpose, each with why, and
/// the table of them on the algorithms page (ADR-1690).
/// </summary>
internal static class NotSupportedAlgorithms
{
    private const string Adr1282 =
        "[ADR-1282](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/"
        + "1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-"
        + "decryption-reveals-no-cause.md)";

    private const string NotInCose =
        "The COSE package doesn't implement it "
        + "([ADR-1409](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/"
        + "1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-"
        + "the-familys-keys-and-algorithms.md), decision 10).";

    /// <summary>
    /// Gets each algorithm, or family of COSE algorithms, that the packages leave out.
    /// </summary>
    public static Entry[] Entries { get; } =
    [
        new(
            "JWS `none`",
            "RFC 7518 §3.6",
            "It carries no signature, so it proves nothing about who wrote the content, and "
                + $"RFC 8725 §3.2 says to reject it ({Adr1282}).",
            AlgorithmType.DigitalSignature,
            "none",
            []
        ),
        new(
            "JWE `RSA1_5`",
            "RFC 7518 §4.2",
            "RSAES-PKCS1-v1_5 is open to padding-oracle attacks, and RFC 8725 §3.2 says to "
                + $"avoid it: the RSA-OAEP algorithms take its place ({Adr1282}).",
            AlgorithmType.KeyManagement,
            "RSA1_5",
            []
        ),
        new(
            "COSE `-25` to `-34`, ECDH-ES and ECDH-SS",
            "RFC 9053 §6.3, RFC 9053 §6.4",
            NotInCose,
            AlgorithmType.Unspecified,
            null,
            [.. Enumerable.Range(-34, 10)]
        ),
        new(
            "COSE `-10` to `-13`, direct key with HKDF",
            "RFC 9053 §6.1.2",
            NotInCose,
            AlgorithmType.Unspecified,
            null,
            [-13, -12, -11, -10]
        ),
        new(
            "COSE `10` to `13` and `30` to `33`, AES-CCM",
            "RFC 9053 §4.2",
            NotInCose,
            AlgorithmType.Unspecified,
            null,
            [10, 11, 12, 13, 30, 31, 32, 33]
        ),
        new(
            "COSE `24`, ChaCha20/Poly1305",
            "RFC 9053 §4.3",
            NotInCose,
            AlgorithmType.Unspecified,
            null,
            [24]
        ),
        new(
            "COSE `14`, `15`, `25` and `26`, AES-MAC",
            "RFC 9053 §3.2",
            NotInCose,
            AlgorithmType.Unspecified,
            null,
            [14, 15, 25, 26]
        ),
    ];

    /// <summary>
    /// Writes the table of the algorithms the packages leave out.
    /// </summary>
    /// <returns>The table's Markdown.</returns>
    public static string CreateTable()
    {
        var rows = Entries.Select(x =>
            new[]
            {
                x.Identifier,
                AlgorithmSpecifications.ToLinks(x.Specification),
                x.Why,
            }
        );
        return MarkdownTable.Write(["Identifier", "Specification", "Why"], rows);
    }

    /// <summary>
    /// An algorithm, or a family of COSE algorithms, that the packages leave out.
    /// </summary>
    /// <param name="Identifier">The identifier cell's text.</param>
    /// <param name="Specification">The specification, cited as
    /// <see cref="AlgorithmSpecifications"/> cites one.</param>
    /// <param name="Why">Why the packages leave it out.</param>
    /// <param name="JoseType">The type of a JOSE algorithm.</param>
    /// <param name="JoseCode">The identifier of a JOSE algorithm, or <c>null</c> for COSE
    /// algorithms.</param>
    /// <param name="CoseIdentifiers">The identifiers of the COSE algorithms.</param>
    internal sealed record Entry(
        string Identifier,
        string Specification,
        string Why,
        AlgorithmType JoseType,
        string? JoseCode,
        int[] CoseIdentifiers
    );
}
