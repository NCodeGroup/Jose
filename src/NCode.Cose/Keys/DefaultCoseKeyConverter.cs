// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Cbor;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Options;
using NCode.Buffers;
using NCode.Cose.Algorithms;
using NCode.Cose.Cbor;
using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Cose.Keys;

/// <summary>
/// Provides the default implementation of <see cref="ICoseKeyConverter"/>: a COSE_Key is mapped onto a JSON Web Key,
/// read by its key type's JSON Web Key projection and imported through the registered secret key types, so every
/// asymmetric key type the JOSE stack serves can be read. A symmetric COSE_Key is read on its own into a secret key
/// that the registered secret key factory creates, with the Base IV it carries.
/// </summary>
// See ADR-1409 and ADR-1740.
internal class DefaultCoseKeyConverter(
    ICoseKeyTypeCatalog keyTypeCatalog,
    ICoseAlgorithmCatalog algorithmCatalog,
    ISecretKeyTypeCatalog secretKeyTypeCatalog,
    IJsonWebKeyProjectionCatalog jsonWebKeyProjectionCatalog,
    ISecretKeyFactory secretKeyFactory,
    IOptions<CoseOptions> options
) : ICoseKeyConverter
{
    /// <summary>
    /// The label of the <c>k</c> parameter, which holds the key value of a <c>Symmetric</c> COSE_Key (RFC 9053 §6.1).
    /// </summary>
    private const int SymmetricKeyValueLabel = -1;

    private ICoseKeyTypeCatalog KeyTypeCatalog { get; } = keyTypeCatalog;
    private ICoseAlgorithmCatalog AlgorithmCatalog { get; } = algorithmCatalog;
    private ISecretKeyTypeCatalog SecretKeyTypeCatalog { get; } = secretKeyTypeCatalog;
    private IJsonWebKeyProjectionCatalog JsonWebKeyProjectionCatalog { get; } =
        jsonWebKeyProjectionCatalog;

    /// <summary>
    /// Gets the factory that creates the secret key of a symmetric COSE_Key.
    /// </summary>
    private ISecretKeyFactory SecretKeyFactory { get; } = secretKeyFactory;
    private CoseOptions Options { get; } = options.Value;

    private static CoseException InvalidKey(string message, Exception? inner = null) =>
        inner is null
            ? new CoseException(CoseFailureCodes.InvalidKey, message)
            : new CoseException(CoseFailureCodes.InvalidKey, message, inner);

    private static CoseException Unsupported(string code, string message) => new(code, message);

    /// <inheritdoc />
    public SecretKey ReadPublicKey(ReadOnlyMemory<byte> encodedKey)
    {
        var map = CborGuard.ReadRootMap(encodedKey, Options);
        return ConvertMap(map);
    }

    /// <inheritdoc />
    public IReadOnlyList<SecretKey> ReadPublicKeySet(ReadOnlyMemory<byte> encodedKeySet)
    {
        CborGuard.CheckSize(encodedKeySet, Options);

        List<IReadOnlyDictionary<CoseLabel, CoseValue>> maps;
        try
        {
            var reader = CborGuard.NewReader(encodedKeySet);
            if (reader.PeekState() != CborReaderState.StartArray)
                throw CborGuard.Invalid("The COSE_KeySet is not an array.");

            var length = reader.ReadStartArray()
                ?? throw CborGuard.Invalid("The COSE_KeySet uses an indefinite length.");
            if (Options.MaxNestingDepth < 2)
                throw new CoseException(
                    CoseFailureCodes.LimitExceeded,
                    "The CBOR data item is nested deeper than the limit."
                );

            // The declared length is peer data.
            var capacity = Math.Min(length, reader.BytesRemaining);
            maps = new List<IReadOnlyDictionary<CoseLabel, CoseValue>>(capacity);
            for (var index = 0; index < length; index++)
            {
                var map = CborGuard.ReadMap(reader, Options.MaxNestingDepth - 1);
                maps.Add(map);
            }

            reader.ReadEndArray();
            if (reader.BytesRemaining != 0)
                throw CborGuard.Invalid("The input has bytes after the COSE_KeySet.");
        }
        catch (Exception exception) when (CborGuard.IsReaderException(exception))
        {
            throw CborGuard.Invalid("The COSE_KeySet is malformed.", exception);
        }

        var keys = new List<SecretKey>(maps.Count);
        foreach (var map in maps)
        {
            try
            {
                var key = ConvertMap(map);
                keys.Add(key);
            }
            catch (CoseException exception)
                when (exception.FailureCode
                        is CoseFailureCodes.UnsupportedKeyType
                            or CoseFailureCodes.UnsupportedAlgorithm
                )
            {
                // A key this host cannot use is skipped, as a JSON Web Key Set reader skips one (RFC 7517 §5).
            }
        }

        return keys;
    }

    /// <inheritdoc />
    public CoseSymmetricKey ReadSymmetricKey(ReadOnlyMemory<byte> encodedKey)
    {
        var map = CborGuard.ReadRootMap(encodedKey, Options);

        if (!map.TryGetValue(CoseKeyParameterLabels.KeyType, out var ktyValue))
            throw InvalidKey("The COSE_Key has no key type.");

        if (!ktyValue.TryGetInt64(out var ktyLong) || ktyLong != CoseKeyTypeIdentifiers.Symmetric)
            throw InvalidKey("The key type of the COSE_Key is not Symmetric.");

        if (
            !map.TryGetValue(SymmetricKeyValueLabel, out var keyValue)
            || !keyValue.TryGetByteString(out var keyBytes)
            || keyBytes.IsEmpty
        )
            throw InvalidKey(
                "The COSE_Key does not carry its key value as a non-empty byte string."
            );

        var keyId = ReadKeyId(map);
        var joseAlgorithm = ReadJoseAlgorithm(map);
        var use = ReadSymmetricUse(map);
        var baseIv = ReadBaseIv(map);

        var keyMetadata = new KeyMetadata
        {
            KeyId = keyId,
            Algorithm = joseAlgorithm,
            Use = use,
        };
        var secretKey = SecretKeyFactory.CreateSymmetric(keyMetadata, keyBytes.Span);
        return new CoseSymmetricKey { SecretKey = secretKey, BaseIv = baseIv };
    }

    /// <summary>
    /// Reads the <c>key_ops</c> of a symmetric COSE_Key as the key's use: <c>sig</c> for the sign, verify and MAC
    /// operations, and <c>enc</c> for the encrypt, wrap and derive operations (RFC 9052 §7.1).
    /// </summary>
    /// <param name="map">The COSE_Key map.</param>
    /// <returns>The key's use, or <c>null</c> when the map has no <c>key_ops</c>.</returns>
    /// <exception cref="CoseException">The <c>key_ops</c> are not an array of known operations of one use.</exception>
    private static string? ReadSymmetricUse(IReadOnlyDictionary<CoseLabel, CoseValue> map)
    {
        if (!map.TryGetValue(CoseKeyParameterLabels.KeyOperations, out var operationsValue))
            return null;

        if (!operationsValue.TryGetArray(out var elements))
            throw InvalidKey("The key operations of the COSE_Key are not an array.");

        if (elements.Count == 0)
            throw InvalidKey("The key operations of the COSE_Key name no operation.");

        var usesSignature = false;
        var usesEncryption = false;
        foreach (var element in elements)
        {
            if (!element.TryGetInt64(out var operation))
                throw InvalidKey("A key operation of the COSE_Key is not an integer.");

            switch (operation)
            {
                case CoseKeyOperations.Sign
                or CoseKeyOperations.Verify
                or CoseKeyOperations.MacCreate
                or CoseKeyOperations.MacVerify:
                    usesSignature = true;
                    break;
                case CoseKeyOperations.Encrypt
                or CoseKeyOperations.Decrypt
                or CoseKeyOperations.WrapKey
                or CoseKeyOperations.UnwrapKey
                or CoseKeyOperations.DeriveKey
                or CoseKeyOperations.DeriveBits:
                    usesEncryption = true;
                    break;
                default:
                    throw InvalidKey("A key operation of the COSE_Key is not registered.");
            }
        }

        if (usesSignature && usesEncryption)
            throw InvalidKey(
                "The key operations of the COSE_Key combine signature and encryption operations."
            );

        return usesSignature ? SecretKeyUses.Signature : SecretKeyUses.Encryption;
    }

    /// <summary>
    /// Reads and copies the <c>Base IV</c> of a COSE_Key. Its size is checked when a message's nonce is made with it.
    /// </summary>
    /// <param name="map">The COSE_Key map.</param>
    /// <returns>The Base IV, or <c>null</c> when the map has none.</returns>
    /// <exception cref="CoseException">The <c>Base IV</c> is not a non-empty byte string.</exception>
    // See ADR-1737 decision 2 and ADR-1740.
    private static ReadOnlyMemory<byte>? ReadBaseIv(IReadOnlyDictionary<CoseLabel, CoseValue> map)
    {
        if (!map.TryGetValue(CoseKeyParameterLabels.BaseIv, out var baseIvValue))
            return null;

        if (!baseIvValue.TryGetByteString(out var baseIvBytes) || baseIvBytes.IsEmpty)
            throw InvalidKey("The Base IV of the COSE_Key is not a non-empty byte string.");

        return baseIvBytes.ToArray();
    }

    /// <inheritdoc />
    public byte[] WritePublicKey(SecretKey secretKey)
    {
        var map = BuildMap(secretKey);
        return CborMapWriter.EncodeMap(map);
    }

    /// <inheritdoc />
    public byte[] WritePublicKeySet(IReadOnlyCollection<SecretKey> secretKeys)
    {
        ArgumentNullException.ThrowIfNull(secretKeys);

        var capacity = secretKeys is IReadOnlyCollection<SecretKey> collection
            ? collection.Count
            : 0;
        var maps = new List<Dictionary<CoseLabel, CoseValue>>(capacity);
        foreach (var secretKey in secretKeys)
        {
            var keyMap = BuildMap(secretKey);
            maps.Add(keyMap);
        }

        var writer = new CborWriter(CborConformanceMode.Strict);
        writer.WriteStartArray(maps.Count);
        foreach (var map in maps)
            CborMapWriter.WriteMap(writer, map);

        writer.WriteEndArray();
        return writer.Encode();
    }

    private Dictionary<CoseLabel, CoseValue> BuildMap(SecretKey secretKey)
    {
        ArgumentNullException.ThrowIfNull(secretKey);

        if (!JsonWebKeyProjectionCatalog.TryExportPublicKey(secretKey, out var jwk))
            throw new ArgumentException(
                "The key has no public form and cannot be written as a COSE_Key.",
                nameof(secretKey)
            );

        if (!KeyTypeCatalog.TryGetKeyTypeByJwkKeyType(jwk.KeyType, out var descriptor))
            throw new ArgumentException(
                "The key type of the key is not a registered COSE key type.",
                nameof(secretKey)
            );

        var map = new Dictionary<CoseLabel, CoseValue>
        {
            [CoseKeyParameterLabels.KeyType] = CoseValue.FromInt64(descriptor.Identifier),
        };

        if (!string.IsNullOrEmpty(secretKey.KeyId))
        {
            var keyIdBytes = CoseKeyIdentifiers.GetBytes(secretKey.KeyId);
            map[CoseKeyParameterLabels.KeyId] = CoseValue.FromByteString(keyIdBytes);
        }

        if (descriptor.RequiresAlgorithm)
        {
            CoseAlgorithmBinding? match = null;
            var matchCount = 0;
            foreach (var binding in AlgorithmCatalog.Algorithms)
            {
                if (
                    binding.Algorithm.Kind == CoseAlgorithmKind.Signature
                    && string.Equals(
                        binding.JoseAlgorithm.Name,
                        jwk.Algorithm,
                        StringComparison.Ordinal
                    )
                )
                {
                    match = binding;
                    matchCount++;
                }
            }

            if (match is null || matchCount != 1)
                throw new ArgumentException(
                    "The algorithm of the key does not name exactly one registered COSE algorithm.",
                    nameof(secretKey)
                );

            map[CoseKeyParameterLabels.Algorithm] = CoseValue.FromInt64(match.Algorithm.Identifier);
        }

        foreach (var parameter in descriptor.Parameters)
        {
            if (parameter.IsPrivate || jwk.GetMember(parameter.JwkMember) is not { } member)
                continue;

            switch (parameter.Encoding)
            {
                case CoseKeyParameterEncoding.ByteString:
                    try
                    {
                        using var decodedLease = BinaryTextEncoding.RentDecoded(
                            member,
                            BinaryTextFormat.Base64UrlStrict,
                            isSensitive: false,
                            out Span<byte> decoded
                        );
                        map[parameter.Label] = CoseValue.FromByteString(decoded);
                    }
                    catch (FormatException exception)
                    {
                        throw new ArgumentException(
                            "A member of the key is not base64url text.",
                            nameof(secretKey),
                            exception
                        );
                    }

                    break;
                default:
                    if (
                        !KeyTypeCatalog.TryGetCurveByJwkName(
                            descriptor.Identifier,
                            member,
                            out var curve
                        )
                    )
                        throw new ArgumentException(
                            "The curve of the key is not a registered COSE curve.",
                            nameof(secretKey)
                        );

                    map[parameter.Label] = CoseValue.FromInt64(curve.Identifier);
                    break;
            }
        }

        return map;
    }

    /// <summary>
    /// Reads the <c>kid</c> of a COSE_Key as a key identifier.
    /// </summary>
    /// <param name="map">The COSE_Key map.</param>
    /// <returns>The key identifier, or <c>null</c> when the map has no <c>kid</c>.</returns>
    /// <exception cref="CoseException">The <c>kid</c> is not a byte string.</exception>
    private static string? ReadKeyId(IReadOnlyDictionary<CoseLabel, CoseValue> map)
    {
        if (!map.TryGetValue(CoseKeyParameterLabels.KeyId, out var kidValue))
            return null;

        if (!kidValue.TryGetByteString(out var kidBytes))
            throw InvalidKey("The key identifier of the COSE_Key is not a byte string.");

        return CoseKeyIdentifiers.GetKeyId(kidBytes.Span);
    }

    /// <summary>
    /// Reads the <c>alg</c> of a COSE_Key as the name of its registered JOSE algorithm.
    /// </summary>
    /// <param name="map">The COSE_Key map.</param>
    /// <returns>The JOSE algorithm name, or <c>null</c> when the map has no <c>alg</c>.</returns>
    /// <exception cref="CoseException">The <c>alg</c> names no registered algorithm.</exception>
    private string? ReadJoseAlgorithm(IReadOnlyDictionary<CoseLabel, CoseValue> map)
    {
        if (!map.TryGetValue(CoseKeyParameterLabels.Algorithm, out var algValue))
            return null;

        if (
            !algValue.TryGetInt64(out var algLong)
            || algLong is < int.MinValue or > int.MaxValue
            || !AlgorithmCatalog.TryGet((int)algLong, out var binding)
        )
            throw Unsupported(
                CoseFailureCodes.UnsupportedAlgorithm,
                "The algorithm of the COSE_Key is not registered."
            );

        return binding.Algorithm.JoseAlgorithmName;
    }

    private SecretKey ConvertMap(IReadOnlyDictionary<CoseLabel, CoseValue> map)
    {
        if (!map.TryGetValue(CoseKeyParameterLabels.KeyType, out var ktyValue))
            throw InvalidKey("The COSE_Key has no key type.");

        if (ktyValue.TryGetTextString(out _))
            throw Unsupported(
                CoseFailureCodes.UnsupportedKeyType,
                "The key type of the COSE_Key is not registered."
            );

        if (!ktyValue.TryGetInt64(out var ktyLong))
            throw InvalidKey("The key type of the COSE_Key is not an integer.");

        if (
            ktyLong is < int.MinValue or > int.MaxValue
            || !KeyTypeCatalog.TryGetKeyType((int)ktyLong, out var descriptor)
        )
            throw Unsupported(
                CoseFailureCodes.UnsupportedKeyType,
                "The key type of the COSE_Key is not registered."
            );

        var keyId = ReadKeyId(map);
        var joseAlgorithm = ReadJoseAlgorithm(map);

        string[]? keyOperations = null;
        string? use = null;
        if (map.TryGetValue(CoseKeyParameterLabels.KeyOperations, out var opsValue))
        {
            keyOperations = ReadKeyOperations(opsValue);
            use = ResolveUse(keyOperations);
        }

        if (map.ContainsKey(CoseKeyParameterLabels.BaseIv))
            throw InvalidKey("The COSE_Key carries a Base IV, which a public key does not use.");

        if (descriptor.RequiresAlgorithm && joseAlgorithm is null)
            throw InvalidKey("The COSE_Key does not carry the algorithm its key type requires.");

        var members = new JsonObject { [JsonWebKeyParameterNames.KeyType] = descriptor.JwkKeyType };
        foreach (var parameter in descriptor.Parameters)
        {
            if (!map.TryGetValue(parameter.Label, out var value))
                continue;

            if (parameter.IsPrivate)
                throw InvalidKey("The COSE_Key carries private key material.");

            if (parameter.Encoding == CoseKeyParameterEncoding.ByteString)
            {
                if (!value.TryGetByteString(out var bytes))
                    throw InvalidKey("A parameter of the COSE_Key is not a byte string.");

                members[parameter.JwkMember] = BinaryTextEncoding.EncodeToString(
                    bytes.Span,
                    BinaryTextFormat.Base64UrlStrict
                );
            }
            else
            {
                if (!value.TryGetInt64(out var curveLong))
                    throw InvalidKey("The curve of the COSE_Key is not an integer.");

                if (
                    curveLong is < int.MinValue or > int.MaxValue
                    || !KeyTypeCatalog.TryGetCurve(
                        descriptor.Identifier,
                        (int)curveLong,
                        out var curve
                    )
                )
                    throw Unsupported(
                        CoseFailureCodes.UnsupportedKeyType,
                        "The curve of the COSE_Key is not registered."
                    );

                members[parameter.JwkMember] = curve.JwkCurveName;
            }
        }

        if (keyId is not null)
            members[JsonWebKeyParameterNames.KeyId] = keyId;

        if (joseAlgorithm is not null)
            members[JsonWebKeyParameterNames.Algorithm] = joseAlgorithm;

        if (keyOperations is not null)
        {
            var operations = new JsonArray();
            foreach (var operation in keyOperations)
                operations.Add((JsonNode)operation);

            members[JsonWebKeyParameterNames.KeyOperations] = operations;
        }

        return Import(members, keyId, joseAlgorithm, use);
    }

    private static string[] ReadKeyOperations(CoseValue value)
    {
        if (!value.TryGetArray(out var elements))
            throw InvalidKey("The key operations of the COSE_Key are not an array.");

        var operations = new List<string>(elements.Count);
        foreach (var element in elements)
        {
            if (!element.TryGetInt64(out var operation))
                throw InvalidKey("A key operation of the COSE_Key is not an integer.");

            var operationName = operation switch
            {
                CoseKeyOperations.Sign => JsonWebKeyOperations.Sign,
                CoseKeyOperations.Verify => JsonWebKeyOperations.Verify,
                CoseKeyOperations.Encrypt => JsonWebKeyOperations.Encrypt,
                CoseKeyOperations.Decrypt => JsonWebKeyOperations.Decrypt,
                CoseKeyOperations.WrapKey => JsonWebKeyOperations.WrapKey,
                CoseKeyOperations.UnwrapKey => JsonWebKeyOperations.UnwrapKey,
                CoseKeyOperations.DeriveKey => JsonWebKeyOperations.DeriveKey,
                CoseKeyOperations.DeriveBits => JsonWebKeyOperations.DeriveBits,
                _ => throw InvalidKey(
                    "A key operation of the COSE_Key is not valid for a public key."
                ),
            };
            operations.Add(operationName);
        }

        return [.. operations];
    }

    private SecretKey Import(JsonObject members, string? keyId, string? joseAlgorithm, string? use)
    {
        var element = JsonSerializer.SerializeToElement(
            members,
            CoseJsonSerializerContext.Default.JsonObject
        );
        var keyMetadata = new KeyMetadata
        {
            KeyId = keyId,
            Algorithm = joseAlgorithm,
            Use = use,
        };
        var result = JsonWebKeyProjectionCatalog.ImportPublicKey(
            SecretKeyTypeCatalog,
            element,
            keyMetadata
        );
        if (result.IsValid)
            return result.SecretKey;

        throw result.FailureCode switch
        {
            JsonWebKeyImportFailureCodes.UnsupportedKeyType
            or JsonWebKeyImportFailureCodes.SymmetricKeyType => Unsupported(
                CoseFailureCodes.UnsupportedKeyType,
                "No registered secret key type imports a public COSE_Key of this key type."
            ),
            JsonWebKeyImportFailureCodes.PrivateKeyMaterial => InvalidKey(
                "The COSE_Key carries private key material."
            ),
            _ => InvalidKey("The COSE_Key cannot be imported as a public key.", result.Exception),
        };
    }

    // ReadKeyOperations admits only the eight registered operations: sign and verify are signature operations, and the
    // other six are encryption operations (RFC 9052 §7.1, RFC 7517 §4.3).
    private static string ResolveUse(string[] keyOperations)
    {
        if (keyOperations.Length == 0)
            throw InvalidKey("The key operations of the COSE_Key name no operation.");

        var usesSignature = false;
        var usesEncryption = false;
        foreach (var operation in keyOperations)
        {
            if (operation is JsonWebKeyOperations.Sign or JsonWebKeyOperations.Verify)
                usesSignature = true;
            else
                usesEncryption = true;
        }

        if (usesSignature && usesEncryption)
            throw InvalidKey(
                "The key operations of the COSE_Key combine signature and encryption operations."
            );

        return usesSignature ? SecretKeyUses.Signature : SecretKeyUses.Encryption;
    }
}
