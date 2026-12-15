// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Profiles;

namespace NCode.Jwt.Tests.Profiles;

// The options copy each collection when it is set (ADR-1686).
public sealed class ValidateIdTokenOptionsTests
{
    /// <summary>
    /// An authentication context class reference that the options accept.
    /// </summary>
    private const string AcrValue = "urn:mace:incommon:iap:silver";

    /// <summary>
    /// An authentication context class reference that a test adds to the caller's list after it is given.
    /// </summary>
    private const string LateAcrValue = "urn:mace:incommon:iap:bronze";

    /// <summary>
    /// An audience the ID token may name besides the client's.
    /// </summary>
    private const string Audience = "https://api.example";

    /// <summary>
    /// An audience that a test adds to the caller's list after it is given.
    /// </summary>
    private const string LateAudience = "https://other.example";

    #region AcceptedAcrValues Property Tests

    [Fact]
    public void AcceptedAcrValues_WhenTheCallersListChanges_KeepsTheValuesItWasGiven()
    {
        List<string> values = [AcrValue];
        var options = new ValidateIdTokenOptions { AcceptedAcrValues = values };

        values.Add(LateAcrValue);

        Assert.NotNull(options.AcceptedAcrValues);
        Assert.Equal(AcrValue, Assert.Single(options.AcceptedAcrValues));
    }

    #endregion

    #region TrustedAudiences Property Tests

    [Fact]
    public void TrustedAudiences_WhenTheCallersListChanges_KeepsTheAudiencesItWasGiven()
    {
        List<string> audiences = [Audience];
        var options = new ValidateIdTokenOptions { TrustedAudiences = audiences };

        audiences.Add(LateAudience);

        Assert.NotNull(options.TrustedAudiences);
        Assert.Equal(Audience, Assert.Single(options.TrustedAudiences));
    }

    #endregion
}
