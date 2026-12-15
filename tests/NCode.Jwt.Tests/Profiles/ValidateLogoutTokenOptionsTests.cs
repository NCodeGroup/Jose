// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Profiles;

namespace NCode.Jwt.Tests.Profiles;

// The options copy each collection when it is set (ADR-1686).
public sealed class ValidateLogoutTokenOptionsTests
{
    /// <summary>
    /// An audience the logout token may name besides the client's.
    /// </summary>
    private const string Audience = "https://api.example";

    /// <summary>
    /// An audience that a test adds to the caller's list after it is given.
    /// </summary>
    private const string LateAudience = "https://other.example";

    #region TrustedAudiences Property Tests

    [Fact]
    public void TrustedAudiences_WhenTheCallersListChanges_KeepsTheAudiencesItWasGiven()
    {
        List<string> audiences = [Audience];
        var options = new ValidateLogoutTokenOptions { TrustedAudiences = audiences };

        audiences.Add(LateAudience);

        Assert.NotNull(options.TrustedAudiences);
        Assert.Equal(Audience, Assert.Single(options.TrustedAudiences));
    }

    #endregion
}
