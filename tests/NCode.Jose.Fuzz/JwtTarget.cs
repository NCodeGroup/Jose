// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Validation;

namespace NCode.Jose.Fuzz;

/// <summary>
/// Provides the <c>jwt</c> target: a JWT claim set, signed with the fuzz key as the payload of a JWS and validated, with
/// its claims read into a claims identity when it validates.
/// </summary>
// See ADR-1692 decision 3: a check of a token returns a result and never throws for a token that fails.
internal static class JwtTarget
{
    /// <summary>
    /// The name of the target, which keys it in <see cref="FuzzTargets"/> and scopes the known findings it lets pass.
    /// </summary>
    public const string Name = "jwt";

    /// <summary>
    /// The issuer that the validation requires, and that the seeds name.
    /// </summary>
    private const string Issuer = "https://issuer.example";

    /// <summary>
    /// The audience that the validation requires, and that the seeds name.
    /// </summary>
    private const string Audience = "https://api.example";

    /// <summary>
    /// Gets the encoder that signs the input as the payload of a JWS with the fuzz key.
    /// </summary>
    private static JoseEncoder Encoder { get; } =
        FuzzServices
            .Get<IJoseSerializer>()
            .CreateEncoder(new JoseSigningParameters(FuzzServices.Hs256));

    /// <summary>
    /// Gets the parameters that validate a token with the fuzz key, the issuer, the audience and the lifetime.
    /// </summary>
    private static JwtValidationParameters Parameters { get; } =
        new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }
            .UseValidationKeys([FuzzServices.Key])
            .ValidateIssuer(Issuer)
            .ValidateAudience(Audience)
            .ValidateTokenLifetime();

    /// <summary>
    /// Signs the input as the payload of a JWS, validates the token, and reads the claims of a token that validates.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Run(ReadOnlySpan<byte> input)
    {
        ReadOnlyMemory<byte> payload = input.ToArray();
        var token = FuzzServices.Wait(ct => Encoder.EncodeAsync(payload, ct));
        FuzzServices.Attempt(
            Name,
            () =>
            {
                var validator = FuzzServices.Get<IJwtValidator>();
                var result = FuzzServices.Wait(ct =>
                    validator.ValidateAsync(token, Parameters, ct)
                );
                if (result.IsValid)
                    FuzzServices.Wait(result.GetClaimsIdentityAsync);
            },
            static _ => false
        );
    }

    /// <summary>
    /// Writes the seeds: two claim sets that the validation accepts.
    /// </summary>
    /// <param name="seeds">The writer of the target's seed corpus.</param>
    /// <param name="cancellationToken">A token that cancels the writing.</param>
    /// <returns>A task that is already complete.</returns>
    public static ValueTask WriteSeedsAsync(SeedWriter seeds, CancellationToken cancellationToken)
    {
        const string claims = $$"""{"iss":"{{Issuer}}","aud":"{{Audience}}","exp":4102444800""";
        seeds.Write("claims.json", claims + ""","sub":"alice","nbf":1767225600,"scope":"a b"}""");
        seeds.Write("types.json", claims + ""","n":-1.5e3,"b":true,"z":null,"r":["x",{"k":[]}]}""");
        return ValueTask.CompletedTask;
    }
}
