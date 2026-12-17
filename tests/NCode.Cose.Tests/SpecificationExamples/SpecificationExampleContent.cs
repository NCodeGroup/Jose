// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Creates the content the published COSE examples sign, authenticate or encrypt, so no test class decodes it itself.
/// </summary>
internal static class SpecificationExampleContent
{
    /// <summary>
    /// Creates the content the published examples sign, authenticate or encrypt, <c>This is the content.</c>, as a new
    /// array on each call, so no test shares a buffer with another test that runs beside it.
    /// </summary>
    /// <returns>The content.</returns>
    public static byte[] Create() => CoseTestKeys.Hex(CoseTestKeys.Content);
}
