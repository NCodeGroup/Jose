// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Tests;

public class JoseSerializerOptionsTests
{
    #region MaxDecompressedSizeBytes Property Tests

    [Fact]
    public void MaxDecompressedSizeBytes_WhenNotSet_IsOneMebibyte()
    {
        var options = new JoseSerializerOptions();

        Assert.Equal(1_048_576, options.MaxDecompressedSizeBytes);
    }

    #endregion
}
