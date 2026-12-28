// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt.Validation;

namespace NCode.Cwt.Tests.Validation;

// See ADR-1731 decision 3.
public class CwtHeaderClaimsCheckerTests
{
    #region Check Tests

    [Fact]
    public async Task Check_CwtClaimsParameterThatIsNotAMap_ReportsInvalidHeaderClaims()
    {
        await using var host = new CwtTestHost();
        var verified = new CoseVerifiedMessage
        {
            MessageType = CoseMessageType.Sign1,
            Content = ReadOnlyMemory<byte>.Empty,
            // 01 is the integer 1, which is not a map.
            ProtectedHeaders = new Dictionary<CoseLabel, CoseValue>
            {
                [CoseHeaderLabels.CwtClaims] = CoseValue.FromEncodedValue(new byte[] { 0x01 }),
            },
            UnprotectedHeaders = new Dictionary<CoseLabel, CoseValue>(),
            Algorithm = CoseAlgorithms.Es256,
            Key = host.EcPublicKey(),
        };

        var result = CwtHeaderClaimsChecker.Check(
            host.Serializer,
            new Dictionary<CoseLabel, CoseValue>(),
            verified,
            null
        );

        Assert.NotNull(result);
        Assert.Equal(CwtValidationFailureCodes.InvalidHeaderClaims, result.FailureCode);
    }

    #endregion
}
