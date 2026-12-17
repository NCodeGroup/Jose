// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Creates the credentials and the recipients that the tests which encode a published example again sign, authenticate
/// or encrypt with, so a test row names an example key and the algorithms and no test class repeats the lookups.
/// </summary>
internal static class SpecificationExampleCredentials
{
    /// <summary>
    /// Creates the credentials of an example key for an algorithm.
    /// </summary>
    /// <param name="host">The test host whose algorithm catalog and key factory create the credentials.</param>
    /// <param name="key">The name of the example key, one of the constants of
    /// <see cref="SpecificationExampleKeys"/>.</param>
    /// <param name="keyId">The key identifier the example names, or <c>null</c> for a key without one.</param>
    /// <param name="algorithm">The identifier of the algorithm the key is used with.</param>
    /// <returns>The credentials.</returns>
    public static CoseCredentials Create(
        CoseTestHost host,
        string key,
        string? keyId,
        int algorithm
    )
    {
        Assert.True(host.Algorithms.TryGet(algorithm, out var binding));
        return new CoseCredentials(
            SpecificationExampleKeys.Create(host, key, keyId),
            binding.Algorithm
        );
    }

    /// <summary>
    /// Creates the recipients of a <c>COSE_Mac</c> or <c>COSE_Encrypt</c> example: one recipient that distributes the
    /// content key with an example key.
    /// </summary>
    /// <param name="host">The test host whose algorithm catalog and key factory create the recipients.</param>
    /// <param name="key">The name of the recipient's example key, one of the constants of
    /// <see cref="SpecificationExampleKeys"/>.</param>
    /// <param name="keyId">The key identifier the recipient names.</param>
    /// <param name="algorithm">The identifier of the MAC or content encryption algorithm.</param>
    /// <param name="keyDistributionAlgorithm">The identifier of the recipient's key distribution algorithm.</param>
    /// <returns>The recipients.</returns>
    public static CoseRecipients CreateRecipients(
        CoseTestHost host,
        string key,
        string? keyId,
        int algorithm,
        int keyDistributionAlgorithm
    )
    {
        Assert.True(host.Algorithms.TryGet(algorithm, out var binding));
        var recipient = new CoseRecipient(Create(host, key, keyId, keyDistributionAlgorithm));
        return new CoseRecipients(binding.Algorithm, [recipient]);
    }
}
