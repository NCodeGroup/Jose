// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Cose.Algorithms;
using NCode.Cose.Cbor;
using NCode.Cose.Messages;

namespace NCode.Cose.Tests.Messages;

public class CoseHeaderPolicyTests
{
    private static IReadOnlyDictionary<CoseLabel, CoseValue> Empty { get; } =
        new Dictionary<CoseLabel, CoseValue>();

    private static CoseValue Value(string hex) =>
        CoseValue.FromEncodedValue(
            BinaryTextEncoding.DecodeToArray(hex, BinaryTextFormat.HexUpper)
        );

    private static Dictionary<CoseLabel, CoseValue> Map(
        params (CoseLabel Label, CoseValue Value)[] entries
    )
    {
        var map = new Dictionary<CoseLabel, CoseValue>();
        foreach (var (label, value) in entries)
            map[label] = value;

        return map;
    }

    private static ParsedCoseLayer Layer(
        IReadOnlyDictionary<CoseLabel, CoseValue> protectedHeaders,
        IReadOnlyDictionary<CoseLabel, CoseValue>? unprotectedHeaders = null
    ) =>
        new()
        {
            ProtectedBytes = CborMapWriter.EncodeProtected(protectedHeaders),
            Protected = protectedHeaders,
            Unprotected = unprotectedHeaders ?? Empty,
        };

    private static string FailureCode(Action action) =>
        Assert.Throws<CoseException>(action).FailureCode;

    #region ValidateRead Tests

    [Theory]
    [InlineData(1, "4101")]
    [InlineData(2, "01")]
    [InlineData(2, "80")]
    [InlineData(2, "814101")]
    [InlineData(3, "20")]
    [InlineData(16, "4101")]
    [InlineData(4, "6161")]
    [InlineData(5, "01")]
    public void ValidateRead_ParameterOfTheWrongShape_ThrowsInvalidHeader(int label, string hex)
    {
        var protectedHeaders = Map((label, Value(hex)));

        Assert.Equal(
            CoseFailureCodes.InvalidHeader,
            FailureCode(() => CoseHeaderPolicy.ValidateRead(protectedHeaders, Empty))
        );
    }

    [Theory]
    [InlineData(3, "00")]
    [InlineData(3, "6161")]
    [InlineData(16, "183D")]
    [InlineData(16, "6161")]
    public void ValidateRead_ContentTypeOrTypeOfAnAllowedShape_IsAccepted(int label, string hex)
    {
        var protectedHeaders = Map((label, Value(hex)));

        CoseHeaderPolicy.ValidateRead(protectedHeaders, Empty);
    }

    [Theory]
    [InlineData(32, "01")]
    [InlineData(32, "80")]
    [InlineData(32, "814101")]
    [InlineData(33, "01")]
    [InlineData(33, "80")]
    [InlineData(33, "814101")]
    [InlineData(34, "4101")]
    [InlineData(34, "822001")]
    [InlineData(35, "4101")]
    public void ValidateRead_X509ParameterOfTheWrongShape_ThrowsInvalidHeader(int label, string hex)
    {
        var protectedHeaders = Map((label, Value(hex)));

        Assert.Equal(
            CoseFailureCodes.InvalidHeader,
            FailureCode(() => CoseHeaderPolicy.ValidateRead(protectedHeaders, Empty))
        );
    }

    [Theory]
    [InlineData(32, "4101")]
    [InlineData(32, "8241014102")]
    [InlineData(33, "4101")]
    [InlineData(33, "8241014102")]
    [InlineData(34, "82204101")]
    [InlineData(35, "6161")]
    public void ValidateRead_X509ParameterOfAnAllowedShape_IsAccepted(int label, string hex)
    {
        var unprotectedHeaders = Map((label, Value(hex)));

        CoseHeaderPolicy.ValidateRead(Empty, unprotectedHeaders);
    }

    [Fact]
    public void ValidateRead_CritListingATextLabel_IsAccepted()
    {
        var protectedHeaders = Map(
            (CoseHeaderLabels.Critical, CoseValue.FromLabels(["x"])),
            ("x", CoseValue.FromInt64(1))
        );

        CoseHeaderPolicy.ValidateRead(protectedHeaders, Empty);
    }

    [Fact]
    public void ValidateRead_UnprotectedPartialIv_IsAccepted()
    {
        var unprotectedHeaders = Map(
            (CoseHeaderLabels.PartialInitializationVector, Value("4261A7"))
        );

        CoseHeaderPolicy.ValidateRead(Empty, unprotectedHeaders);
    }

    [Fact]
    public void ValidateRead_IvAndPartialIv_ThrowsInvalidHeader()
    {
        var protectedHeaders = Map((CoseHeaderLabels.InitializationVector, Value("4101")));
        var unprotectedHeaders = Map((CoseHeaderLabels.PartialInitializationVector, Value("4101")));

        Assert.Equal(
            CoseFailureCodes.InvalidHeader,
            FailureCode(() => CoseHeaderPolicy.ValidateRead(protectedHeaders, unprotectedHeaders))
        );
    }

    [Fact]
    public void ValidateRead_TextLabel_IsNotShapeChecked()
    {
        var protectedHeaders = Map(("alg", CoseValue.FromByteString([1])));

        CoseHeaderPolicy.ValidateRead(protectedHeaders, Empty);
    }

    #endregion

    #region ValidateRead Countersignature Tests

    [Theory]
    [InlineData(11, "4101")]
    [InlineData(11, "80")]
    [InlineData(11, "83404040")]
    [InlineData(11, "8183404040")]
    [InlineData(11, "D38340A040")]
    [InlineData(12, "01")]
    public void ValidateRead_CountersignatureOfTheWrongShape_ThrowsInvalidHeader(
        int label,
        string hex
    )
    {
        var unprotectedHeaders = Map((label, Value(hex)));

        Assert.Equal(
            CoseFailureCodes.InvalidHeader,
            FailureCode(() => CoseHeaderPolicy.ValidateRead(Empty, unprotectedHeaders))
        );
    }

    [Theory]
    [InlineData(11, "8340A040")]
    [InlineData(11, "828340A0408340A040")]
    [InlineData(12, "4101")]
    public void ValidateRead_CountersignatureOfAnAllowedShape_IsAccepted(int label, string hex)
    {
        var unprotectedHeaders = Map((label, Value(hex)));

        CoseHeaderPolicy.ValidateRead(Empty, unprotectedHeaders);
    }

    [Theory]
    [InlineData(11, "8340A040")]
    [InlineData(12, "4101")]
    public void ValidateRead_CountersignatureInTheProtectedBucket_ThrowsInvalidHeader(
        int label,
        string hex
    )
    {
        var protectedHeaders = Map((label, Value(hex)));

        Assert.Equal(
            CoseFailureCodes.InvalidHeader,
            FailureCode(() => CoseHeaderPolicy.ValidateRead(protectedHeaders, Empty))
        );
    }

    #endregion

    #region ValidateRead CWT Claims Tests

    // Hand-built CBOR: 01 is an integer, 80 an empty array, A14001 a map with a byte string label (40) and A1F601 a map
    // with a null label (F6).
    [Theory]
    [InlineData("01")]
    [InlineData("80")]
    [InlineData("A14001")]
    [InlineData("A1F601")]
    public void ValidateRead_CwtClaimsOfTheWrongShape_ThrowsInvalidHeader(string hex)
    {
        var protectedHeaders = Map((CoseHeaderLabels.CwtClaims, Value(hex)));

        Assert.Equal(
            CoseFailureCodes.InvalidHeader,
            FailureCode(() => CoseHeaderPolicy.ValidateRead(protectedHeaders, Empty))
        );
    }

    // Hand-built CBOR: A0 is an empty map, A101656572696B77 is {1: "erikw"} and A1617801 is {"x": 1}.
    [Theory]
    [InlineData("A0")]
    [InlineData("A101656572696B77")]
    [InlineData("A1617801")]
    public void ValidateRead_CwtClaimsOfAnAllowedShape_IsAccepted(string hex)
    {
        var protectedHeaders = Map((CoseHeaderLabels.CwtClaims, Value(hex)));

        CoseHeaderPolicy.ValidateRead(protectedHeaders, Empty);
    }

    [Fact]
    public void ValidateRead_UnprotectedCwtClaims_IsAccepted()
    {
        var unprotectedHeaders = Map((CoseHeaderLabels.CwtClaims, Value("A1617801")));

        CoseHeaderPolicy.ValidateRead(Empty, unprotectedHeaders);
    }

    [Fact]
    public void ValidateWrite_CwtClaimsNotAMap_ThrowsWrappingTheRule()
    {
        var protectedHeaders = Map((CoseHeaderLabels.CwtClaims, CoseValue.FromInt64(1)));
        var headers = new CoseHeaderArgument(protectedHeaders, Empty, "options");

        var exception = Assert.Throws<ArgumentException>(() =>
            CoseHeaderPolicy.ValidateWrite(headers, 32)
        );

        var inner = Assert.IsType<CoseException>(exception.InnerException);
        Assert.Equal(CoseFailureCodes.InvalidHeader, inner.FailureCode);
        Assert.Equal("options", exception.ParamName);
    }

    #endregion

    #region EnsureCriticalUnderstood Tests

    [Fact]
    public void EnsureCriticalUnderstood_NoCrit_Returns()
    {
        var protectedHeaders = Map((CoseHeaderLabels.Algorithm, CoseValue.FromInt64(-7)));

        CoseHeaderPolicy.EnsureCriticalUnderstood(protectedHeaders, []);
    }

    [Fact]
    public void EnsureCriticalUnderstood_LibraryLabel_IsUnderstood()
    {
        var protectedHeaders = Map(
            (CoseHeaderLabels.Critical, CoseValue.FromLabels([CoseHeaderLabels.KeyId])),
            (CoseHeaderLabels.KeyId, CoseValue.FromByteString([1]))
        );

        CoseHeaderPolicy.EnsureCriticalUnderstood(protectedHeaders, []);
    }

    [Fact]
    public void EnsureCriticalUnderstood_TextLabelTheCallerUnderstands_Returns()
    {
        var protectedHeaders = Map(
            (CoseHeaderLabels.Critical, CoseValue.FromLabels(["x"])),
            ("x", CoseValue.FromInt64(1))
        );

        CoseHeaderPolicy.EnsureCriticalUnderstood(protectedHeaders, ["x"]);
    }

    [Fact]
    public void EnsureCriticalUnderstood_TextLabelNotUnderstood_ThrowsCriticalHeaderNotUnderstood()
    {
        var protectedHeaders = Map(
            (CoseHeaderLabels.Critical, CoseValue.FromLabels(["x"])),
            ("x", CoseValue.FromInt64(1))
        );

        Assert.Equal(
            CoseFailureCodes.CriticalHeaderNotUnderstood,
            FailureCode(() => CoseHeaderPolicy.EnsureCriticalUnderstood(protectedHeaders, []))
        );
    }

    #endregion

    #region ValidateWrite Tests

    [Theory]
    [InlineData(5)]
    [InlineData(6)]
    public void ValidateWrite_IvOrPartialIv_Throws(int label)
    {
        var protectedHeaders = Map((label, CoseValue.FromByteString([0])));
        var headers = new CoseHeaderArgument(protectedHeaders, Empty, "options");

        var exception = Assert.Throws<ArgumentException>(() =>
            CoseHeaderPolicy.ValidateWrite(headers, 32)
        );

        Assert.Equal("options", exception.ParamName);
    }

    [Theory]
    [InlineData(11)]
    [InlineData(12)]
    public void ValidateWrite_Countersignature_Throws(int label)
    {
        var unprotectedHeaders = Map((label, Value("4101")));
        var headers = new CoseHeaderArgument(Empty, unprotectedHeaders, "options");

        var exception = Assert.Throws<ArgumentException>(() =>
            CoseHeaderPolicy.ValidateWrite(headers, 32)
        );

        Assert.Equal("options", exception.ParamName);
    }

    [Fact]
    public void ValidateWrite_LabelInBothBuckets_ThrowsWrappingTheRule()
    {
        var protectedHeaders = Map((CoseHeaderLabels.KeyId, CoseValue.FromByteString([1])));
        var unprotectedHeaders = Map((CoseHeaderLabels.KeyId, CoseValue.FromByteString([1])));
        var headers = new CoseHeaderArgument(protectedHeaders, unprotectedHeaders, "options");

        var exception = Assert.Throws<ArgumentException>(() =>
            CoseHeaderPolicy.ValidateWrite(headers, 32)
        );

        var inner = Assert.IsType<CoseException>(exception.InnerException);
        Assert.Equal(CoseFailureCodes.InvalidHeader, inner.FailureCode);
        Assert.Equal("options", exception.ParamName);
    }

    #endregion

    #region ResolveLayerAlgorithm Tests

    [Fact]
    public async Task ResolveLayerAlgorithm_NoAlgorithm_ThrowsInvalidHeader()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(Map());

        Assert.Equal(
            CoseFailureCodes.InvalidHeader,
            FailureCode(() =>
                CoseHeaderPolicy.ResolveLayerAlgorithm(
                    layer,
                    [-7],
                    CoseAlgorithmKind.Signature,
                    host.Algorithms
                )
            )
        );
    }

    [Fact]
    public async Task ResolveLayerAlgorithm_TextAlgorithm_ThrowsUnsupportedAlgorithm()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(Map((CoseHeaderLabels.Algorithm, CoseValue.FromTextString("ES256"))));

        Assert.Equal(
            CoseFailureCodes.UnsupportedAlgorithm,
            FailureCode(() =>
                CoseHeaderPolicy.ResolveLayerAlgorithm(
                    layer,
                    [-7],
                    CoseAlgorithmKind.Signature,
                    host.Algorithms
                )
            )
        );
    }

    [Fact]
    public async Task ResolveLayerAlgorithm_AlgorithmBeyondInt32_ThrowsAlgorithmNotPermitted()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(Map((CoseHeaderLabels.Algorithm, Value("1B0000000100000000"))));

        Assert.Equal(
            CoseFailureCodes.AlgorithmNotPermitted,
            FailureCode(() =>
                CoseHeaderPolicy.ResolveLayerAlgorithm(
                    layer,
                    [-7],
                    CoseAlgorithmKind.Signature,
                    host.Algorithms
                )
            )
        );
    }

    [Fact]
    public async Task ResolveLayerAlgorithm_AlgorithmOfAnotherKind_ThrowsUnsupportedAlgorithm()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(Map((CoseHeaderLabels.Algorithm, CoseValue.FromInt64(5))));

        Assert.Equal(
            CoseFailureCodes.UnsupportedAlgorithm,
            FailureCode(() =>
                CoseHeaderPolicy.ResolveLayerAlgorithm(
                    layer,
                    [5],
                    CoseAlgorithmKind.Signature,
                    host.Algorithms
                )
            )
        );
    }

    [Fact]
    public async Task ResolveLayerAlgorithm_PermittedSignatureAlgorithm_ReturnsTheBinding()
    {
        await using var host = new CoseTestHost();
        var layer = Layer(Map((CoseHeaderLabels.Algorithm, CoseValue.FromInt64(-7))));

        var binding = CoseHeaderPolicy.ResolveLayerAlgorithm(
            layer,
            [-7],
            CoseAlgorithmKind.Signature,
            host.Algorithms
        );

        Assert.Equal(-7, binding.Algorithm.Identifier);
    }

    #endregion
}
