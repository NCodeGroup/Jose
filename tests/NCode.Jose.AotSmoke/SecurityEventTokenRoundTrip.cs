// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Credentials;
using NCode.Jwt.Issuance;
using NCode.Jwt.Profiles;
using NCode.Jwt.Validation;
using NCode.Secrets.Keys;

namespace NCode.Jose.AotSmoke;

/// <summary>
/// Issues a security event token and a logout token with the token profiles' builders, signed with HS256, and
/// validates each under its profile.
/// </summary>
// See ADR-1647.
internal static class SecurityEventTokenRoundTrip
{
    /// <summary>
    /// The event type of the security event token.
    /// </summary>
    private const string EventType =
        "https://schemas.openid.net/secevent/risc/event-type/account-disabled";

    /// <summary>
    /// Issues and validates the security event token and the logout token.
    /// </summary>
    /// <param name="services">The services that hold the JWT issuer and validator.</param>
    /// <param name="key">The symmetric key that signs and validates the tokens.</param>
    /// <param name="credentials">The signing credentials of <paramref name="key"/> with HS256.</param>
    /// <param name="cancellationToken">The token that cancels the round trip.</param>
    /// <returns><see langword="true"/> when both tokens validate under their profiles and each one's event reads back
    /// by its type; otherwise, <see langword="false"/>.</returns>
    public static async ValueTask<bool> RunAsync(
        IServiceProvider services,
        SecretKey key,
        JoseSigningCredentials credentials,
        CancellationToken cancellationToken
    )
    {
        var jwtIssuer = services.GetRequiredService<IJwtIssuer>();
        var validator = services.GetRequiredService<IJwtValidator>();
        var now = TimeProvider.System.GetUtcNow();

        var events = new Dictionary<string, IReadOnlyDictionary<string, object>>
        {
            [EventType] = new Dictionary<string, object> { ["reason"] = "hijacking" },
        };
        var eventToken = await jwtIssuer.IssueAsync(
            new SecurityEventTokenBuilder(
                credentials,
                "https://idp.example.com/",
                ["https://receiver.example.com/"],
                now,
                events
            )
            {
                TransactionId = "8675309",
            }.Build(),
            cancellationToken
        );
        var eventResult = await validator.ValidateAsync(
            eventToken,
            new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
                .UseValidationKeys([key])
                .ValidateSecurityEventToken(
                    "https://idp.example.com/",
                    "https://receiver.example.com/"
                ),
            cancellationToken
        );
        if (
            !eventResult.IsValid
            || eventResult.DecodedJwt is not { } decodedEvent
            || !decodedEvent.TryGetSecurityEvent(EventType, out _)
        )
            return false;

        var logoutToken = await jwtIssuer.IssueAsync(
            new LogoutTokenBuilder(credentials, "https://server.example.com", "s6BhdRkqt3", now)
            {
                SessionId = "08a5019c-17e1-4977-8f42-65a12843ea02",
            }.Build(),
            cancellationToken
        );
        var logoutResult = await validator.ValidateAsync(
            logoutToken,
            new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
                .UseValidationKeys([key])
                .ValidateLogoutToken("https://server.example.com", "s6BhdRkqt3"),
            cancellationToken
        );
        return logoutResult.IsValid
            && logoutResult.DecodedJwt is { } decodedLogout
            && decodedLogout.TryGetSecurityEvent(SecurityEventTypes.BackChannelLogout, out _);
    }
}
