// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Cose.Tests;

public class CoseCountersignatureTargetTests
{
    #region Message Tests

    [Fact]
    public void Message_Always_HasNoSignatureAndNoIndexes()
    {
        var target = CoseCountersignatureTarget.Message;

        Assert.Null(target.SignatureIndex);
        Assert.Empty(target.CountersignatureIndexes);
    }

    #endregion

    #region Signature Tests

    [Fact]
    public void Signature_NegativeIndex_Throws()
    {
        var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            CoseCountersignatureTarget.Signature(-1)
        );

        Assert.Equal("index", exception.ParamName);
    }

    #endregion

    #region Countersignature Tests

    [Fact]
    public void Countersignature_TwoLevels_AppendsEachIndex()
    {
        var target = CoseCountersignatureTarget
            .Signature(1)
            .Countersignature(0)
            .Countersignature(2);

        Assert.Equal(1, target.SignatureIndex);
        Assert.Equal<int>([0, 2], target.CountersignatureIndexes);
    }

    [Fact]
    public void Countersignature_NegativeIndex_Throws()
    {
        var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            CoseCountersignatureTarget.Message.Countersignature(-1)
        );

        Assert.Equal("index", exception.ParamName);
    }

    #endregion

    #region Equals Tests

    [Fact]
    public void Equals_SamePath_IsTrue()
    {
        var left = CoseCountersignatureTarget.Signature(1).Countersignature(0);
        var right = CoseCountersignatureTarget.Signature(1).Countersignature(0);

        Assert.True(left.Equals(right));
    }

    [Fact]
    public void Equals_SamePathAsAnObject_IsTrue()
    {
        var left = CoseCountersignatureTarget.Signature(1).Countersignature(0);
        object right = CoseCountersignatureTarget.Signature(1).Countersignature(0);

        Assert.True(left.Equals(right));
    }

    [Fact]
    public void Equals_OtherSignature_IsFalse()
    {
        var left = CoseCountersignatureTarget.Signature(1);
        var right = CoseCountersignatureTarget.Signature(2);

        Assert.False(left.Equals(right));
    }

    #endregion

    #region GetHashCode Tests

    [Fact]
    public void GetHashCode_SamePath_IsTheSame()
    {
        var left = CoseCountersignatureTarget.Signature(1).Countersignature(0);
        var right = CoseCountersignatureTarget.Signature(1).Countersignature(0);

        Assert.Equal(left.GetHashCode(), right.GetHashCode());
    }

    #endregion

    #region ToString Tests

    [Fact]
    public void ToString_NestedTarget_WritesThePath()
    {
        var target = CoseCountersignatureTarget.Signature(1).Countersignature(0);

        Assert.Equal("signature[1]/countersignature[0]", target.ToString());
    }

    #endregion
}
