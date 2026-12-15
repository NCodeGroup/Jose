// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Site.Reference;

public class AlgorithmTablesTests
{
    #region CreateAsync Tests

    [AllAlgorithmsFact]
    public async Task CreateAsync_WhenEveryPackageIsRegistered_WritesEveryRegionsTable()
    {
        var tables = await AlgorithmTables.CreateAsync(CancellationToken.None);

        Assert.Equal(
            [
                "cose",
                "cose-registered-by-an-application",
                "jwe-compression",
                "jwe-content-encryption",
                "jwe-key-management",
                "jws",
                "not-supported",
                "platform-features",
                "sd-jwt",
            ],
            tables.Keys.Order(StringComparer.Ordinal)
        );
    }

    [AllAlgorithmsFact]
    public async Task CreateAsync_WhenEveryPackageIsRegistered_NamesEachAlgorithmsPackage()
    {
        var tables = await AlgorithmTables.CreateAsync(CancellationToken.None);

        Assert.Contains(
            "| `Ed25519` | [RFC 9864 §2.2](https://www.rfc-editor.org/rfc/rfc9864#section-2.2)"
                + " | `NCode.Jose.EdDsa` | `OKP` on `Ed25519` |",
            tables["jws"],
            StringComparison.Ordinal
        );
    }

    #endregion
}
