// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Site.Reference;

/// <summary>
/// The specification that defines each COSE algorithm that <c>CoseAlgorithms</c>
/// describes, cited as <see cref="AlgorithmSpecifications"/> says (ADR-1691).
/// </summary>
internal static class CoseAlgorithmSpecifications
{
    /// <summary>
    /// Gets the specification of each COSE algorithm, by its identifier in the IANA COSE
    /// Algorithms registry.
    /// </summary>
    public static Dictionary<int, string> ByIdentifier { get; } =
        new()
        {
            [-7] = "RFC 9053 §2.1",
            [-35] = "RFC 9053 §2.1",
            [-36] = "RFC 9053 §2.1",
            [-9] = "RFC 9864 §2.1",
            [-51] = "RFC 9864 §2.1",
            [-52] = "RFC 9864 §2.1",
            [-47] = "RFC 8812 §3.2",
            [-8] = "RFC 9053 §2.2",
            [-19] = "RFC 9864 §2.2",
            [-53] = "RFC 9864 §2.2",
            [-37] = "RFC 8230 §2",
            [-38] = "RFC 8230 §2",
            [-39] = "RFC 8230 §2",
            [-48] = "RFC 9964 §5",
            [-49] = "RFC 9964 §5",
            [-50] = "RFC 9964 §5",
            [-257] = "RFC 8812 §2",
            [-258] = "RFC 8812 §2",
            [-259] = "RFC 8812 §2",
            [4] = "RFC 9053 §3.1",
            [5] = "RFC 9053 §3.1",
            [6] = "RFC 9053 §3.1",
            [7] = "RFC 9053 §3.1",
            [1] = "RFC 9053 §4.1",
            [2] = "RFC 9053 §4.1",
            [3] = "RFC 9053 §4.1",
            [10] = "RFC 9053 §4.2",
            [11] = "RFC 9053 §4.2",
            [12] = "RFC 9053 §4.2",
            [13] = "RFC 9053 §4.2",
            [30] = "RFC 9053 §4.2",
            [31] = "RFC 9053 §4.2",
            [32] = "RFC 9053 §4.2",
            [33] = "RFC 9053 §4.2",
            [24] = "RFC 9053 §4.3",
            [-6] = "RFC 9053 §6.1.1",
            [-25] = "RFC 9053 §6.3.1",
            [-26] = "RFC 9053 §6.3.1",
            [-27] = "RFC 9053 §6.3.1",
            [-28] = "RFC 9053 §6.3.1",
            [-29] = "RFC 9053 §6.4.1",
            [-30] = "RFC 9053 §6.4.1",
            [-31] = "RFC 9053 §6.4.1",
            [-32] = "RFC 9053 §6.4.1",
            [-33] = "RFC 9053 §6.4.1",
            [-34] = "RFC 9053 §6.4.1",
            [-3] = "RFC 9053 §6.2.1",
            [-4] = "RFC 9053 §6.2.1",
            [-5] = "RFC 9053 §6.2.1",
            [-40] = "RFC 8230 §3",
            [-41] = "RFC 8230 §3",
            [-42] = "RFC 8230 §3",
        };
}
