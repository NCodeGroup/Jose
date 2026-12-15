// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose.Algorithms;

namespace NCode.Cose.Tests;

// The parameters copy each collection when it is set, so a change to the caller's collection afterwards changes
// nothing the serializer checks or applies, and refuse a null one (ADR-1680 decision 6 and ADR-1682).
public class CoseVerificationParametersTests
{
    private const int Es256 = CoseAlgorithmIdentifiers.Es256;

    #region ValidAlgorithms Property Tests

    [Fact]
    public void ValidAlgorithms_WhenTheCallersListChanges_KeepsTheListItWasGiven()
    {
        List<int> algorithms = [Es256];
        var parameters = new CoseVerificationParameters { ValidAlgorithms = algorithms, Keys = [] };

        algorithms.Add(CoseAlgorithmIdentifiers.HmacSha256);

        Assert.Equal(Es256, Assert.Single(parameters.ValidAlgorithms));
    }

    #endregion
}
