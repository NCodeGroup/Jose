// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Cose.Algorithms;
using NCode.Jose.Algorithms;
using NCode.Jose.EdDsa.Keys;
using NCode.Secrets.Keys;

namespace NCode.Jose.Site.Reference;

/// <summary>
/// The Package and Key type cells of a JOSE algorithm's row on the algorithms page,
/// computed from the registered algorithms (ADR-1691).
/// </summary>
internal static class AlgorithmCells
{
    /// <summary>
    /// Gets the JSON Web Key <c>kty</c> of each key type an algorithm accepts.
    /// </summary>
    private static Dictionary<Type, string> KeyTypeNames { get; } =
        new()
        {
            [typeof(SymmetricSecretKey)] = "oct",
            [typeof(RsaSecretKey)] = "RSA",
            [typeof(EccSecretKey)] = "EC",
            [typeof(OkpSecretKey)] = "OKP",
            [typeof(AkpSecretKey)] = "AKP",
        };

    /// <summary>
    /// Gets the package that registers an algorithm: the first of
    /// <see cref="RegisteredAlgorithms.Packages"/> whose composition has it.
    /// </summary>
    /// <param name="eachPackage">The algorithms of each composition of the packages.</param>
    /// <param name="algorithm">The algorithm.</param>
    /// <returns>The package's name.</returns>
    public static string PackageOf(
        RegisteredAlgorithms[] eachPackage,
        Algorithm algorithm
    )
    {
        var index = Array.FindIndex(eachPackage, registered =>
            registered.Find(algorithm.Type, algorithm.Name) is not null
        );
        Assert.True(
            index >= 0,
            $"No composition of the packages registers {algorithm.Name}."
        );
        return RegisteredAlgorithms.Packages[index].Name;
    }

    /// <summary>
    /// Writes the keys an algorithm accepts: each key type on a line of its own, with its
    /// curves or sizes, and the package that adds it when that isn't the algorithm's own;
    /// the size of the content key of a content encryption algorithm; or <c>None</c>.
    /// </summary>
    /// <param name="eachPackage">The algorithms of each composition of the packages.</param>
    /// <param name="algorithm">The algorithm.</param>
    /// <returns>The cell's text.</returns>
    public static string KeyOf(RegisteredAlgorithms[] eachPackage, Algorithm algorithm)
    {
        if (algorithm is AuthenticatedEncryptionAlgorithm encryption)
            return $"{encryption.ContentKeySizeBytes * 8}-bit content key";
        if (algorithm is not KeyedAlgorithm keyed)
            return "None";

        var package = PackageOf(eachPackage, algorithm);
        var keyTypes = keyed.KeyTypes.Select(keyType =>
        {
            var text = FormatKeyType(keyType);
            var index = Array.FindIndex(eachPackage, registered =>
                registered.Find(algorithm.Type, algorithm.Name) is KeyedAlgorithm found
                && found.KeyTypes.Any(x => x.KeyClrType == keyType.KeyClrType)
            );
            var keyPackage = RegisteredAlgorithms.Packages[index].Name;
            return keyPackage == package ? text : $"{text},<br />with {keyPackage}";
        });
        return string.Join("<br />", keyTypes);
    }

    /// <summary>
    /// Writes the keys a COSE algorithm accepts as <see cref="KeyOf"/> does, but for a keyed
    /// algorithm the COSE package implements itself, such as ECDH with HKDF (ADR-1735), each
    /// key type names the first package whose binding of the algorithm accepts it.
    /// </summary>
    public static string CoseKeyOf(
        RegisteredAlgorithms[] eachPackage,
        CoseAlgorithm descriptor,
        Algorithm algorithm
    )
    {
        if (
            algorithm is not KeyedAlgorithm keyed
            || eachPackage[^1].Find(algorithm.Type, algorithm.Name) is not null
        )
            return KeyOf(eachPackage, algorithm);

        var keyTypes = keyed.KeyTypes.Select(keyType =>
        {
            var text = FormatKeyType(keyType);
            var index = Array.FindIndex(eachPackage, registered =>
                registered.CoseBindings.Any(binding =>
                    binding.Algorithm.Identifier == descriptor.Identifier
                    && binding.JoseAlgorithm is KeyedAlgorithm found
                    && found.KeyTypes.Any(x => x.KeyClrType == keyType.KeyClrType)
                )
            );
            return index == 0
                ? text
                : $"{text},<br />with {RegisteredAlgorithms.Packages[index].Name}";
        });
        return string.Join("<br />", keyTypes);
    }

    /// <summary>
    /// Writes a key type as its <c>kty</c> with the curves its keys must be on or, for a
    /// key type without curves other than <c>AKP</c>, the sizes it accepts. An
    /// <c>AKP</c> key's size is its parameter set's, which the algorithm names.
    /// </summary>
    /// <param name="keyType">The key type.</param>
    /// <returns>The key type's text.</returns>
    public static string FormatKeyType(AlgorithmKeyType keyType)
    {
        var known = KeyTypeNames.TryGetValue(keyType.KeyClrType, out var name);
        Assert.True(known, $"{keyType.KeyClrType} has no kty in KeyTypeNames: add it.");
        if (keyType.Curves.Count > 0)
        {
            var curves = keyType.Curves.Select(curve => $"`{curve.Name}`");
            return $"`{name}` on {JoinWithOr([.. curves])}";
        }

        if (name == "AKP")
            return "`AKP`";
        return $"`{name}`, {string.Join(", ", keyType.KeyBitSizes.Select(FormatSizes))}";
    }

    /// <summary>
    /// Writes a range of key sizes in bits.
    /// </summary>
    /// <param name="sizes">The sizes.</param>
    /// <returns>The sizes' text, such as <c>2048 to 16384 bits</c>.</returns>
    private static string FormatSizes(KeySizes sizes)
    {
        if (sizes.MinSize == sizes.MaxSize)
            return $"{sizes.MinSize} bits";
        if (sizes.MaxSize == int.MaxValue)
            return $"{sizes.MinSize} bits or more";
        return $"{sizes.MinSize} to {sizes.MaxSize} bits";
    }

    /// <summary>
    /// Joins items as a sentence does, with a line break after each comma so that a long list
    /// takes a line for each of its items but the last two: <c>a</c>, <c>a or b</c>,
    /// <c>a,&lt;br /&gt;b or c</c>.
    /// </summary>
    /// <param name="items">The items.</param>
    /// <returns>The joined text.</returns>
    private static string JoinWithOr(string[] items) =>
        items.Length == 1
            ? items[0]
            : string.Join(",<br />", items[..^1]) + " or " + items[^1];
}
