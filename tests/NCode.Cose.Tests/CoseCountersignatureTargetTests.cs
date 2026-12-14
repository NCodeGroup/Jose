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
        Assert.Throws<ArgumentOutOfRangeException>(() => CoseCountersignatureTarget.Signature(-1));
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
        Assert.Equal([0, 2], target.CountersignatureIndexes);
    }

    #endregion

    #region Equals Tests

    [Fact]
    public void Equals_SamePath_IsTrueAndHashesAlike()
    {
        var left = CoseCountersignatureTarget.Signature(1).Countersignature(0);
        var right = CoseCountersignatureTarget.Signature(1).Countersignature(0);

        Assert.True(left.Equals(right));
        Assert.True(left.Equals((object)right));
        Assert.Equal(left.GetHashCode(), right.GetHashCode());
    }

    [Fact]
    public void Equals_OtherSignature_IsFalse()
    {
        var left = CoseCountersignatureTarget.Signature(1);
        var right = CoseCountersignatureTarget.Signature(2);

        Assert.False(left.Equals(right));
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
