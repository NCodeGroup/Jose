// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.DPoP;
using NCode.Secrets;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests.DPoP;

public class DefaultDPoPProofServiceTests : BaseTests
{
    private const string HttpMethod = "POST";
    private const string HttpUri = "https://op.test/token";

    private static DateTimeOffset StartTime { get; } = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private FakeTimeProvider TimeProvider { get; } = new(StartTime);
    private ServiceProvider ServiceProvider { get; }
    private IAlgorithmCollection AlgorithmCollection { get; }
    private IDPoPProofService ProofService { get; }

    public DefaultDPoPProofServiceTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSingleton<TimeProvider>(TimeProvider);
        serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();

        AlgorithmCollection = ServiceProvider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        ProofService = ServiceProvider.GetRequiredService<IDPoPProofService>();
    }

    protected override async ValueTask DisposeAsyncCore()
    {
        await ServiceProvider.DisposeAsync();
        await base.DisposeAsyncCore();
    }

    #region Scaffolding

    private JoseSigningCredentials CreateCredentials(string algorithmName)
    {
        Assert.True(AlgorithmCollection.TryGetSignatureAlgorithm(algorithmName, out var algorithm));
        SecretKey secretKey = algorithmName.StartsWith("ES", StringComparison.Ordinal)
            ? SecretKeyFactory.CreateEcc(
                new KeyMetadata { KeyId = "dpop" },
                ECDsa.Create(ECCurve.NamedCurves.nistP256)
            )
            : SecretKeyFactory.CreateRsa(new KeyMetadata { KeyId = "dpop" }, RSA.Create(2048));
        return new JoseSigningCredentials(secretKey, algorithm);
    }

    private ValueTask<string> CreateProofAsync(
        JoseSigningCredentials credentials,
        DPoPProofTestOptions options,
        CancellationToken cancellationToken
    ) =>
        ProofService.CreateProofAsync(
            new DPoPProofCreationParameters
            {
                SigningCredentials = credentials,
                HttpMethod = HttpMethod,
                HttpUri = options.HttpUri ?? HttpUri,
                AccessToken = options.AccessToken,
                Nonce = options.Nonce,
            },
            cancellationToken
        );

    private static DPoPProofValidationParameters CreateParameters(
        string httpMethod = HttpMethod,
        string httpUri = HttpUri,
        string? accessToken = null,
        params string[] allowedAlgorithms
    ) =>
        new()
        {
            HttpMethod = httpMethod,
            HttpUri = httpUri,
            AllowedAlgorithms =
                allowedAlgorithms.Length > 0 ? allowedAlgorithms : ["ES256", "PS256"],
            Lifetime = TimeSpan.FromSeconds(60),
            AccessToken = accessToken,
        };

    private static JsonElement DecodeSegment(string proof, int index) =>
        JsonElement.Parse(
            BinaryTextEncoding.DecodeToArray(
                proof.Split('.')[index],
                BinaryTextFormat.Base64UrlStrict
            )
        );

    // Hand-builds an ES256-signed proof so a test can emit headers the service itself never produces.
    private static string BuildEs256Proof(ECDsa ecdsa, object header, object payload)
    {
        var encodedHeader = BinaryTextEncoding.EncodeToString(
            JsonSerializer.SerializeToUtf8Bytes(header),
            BinaryTextFormat.Base64UrlStrict
        );
        var encodedPayload = BinaryTextEncoding.EncodeToString(
            JsonSerializer.SerializeToUtf8Bytes(payload),
            BinaryTextFormat.Base64UrlStrict
        );
        var signingInput = $"{encodedHeader}.{encodedPayload}";
        var signature = ecdsa.SignData(
            SecureEncoding.ASCII.GetBytes(signingInput),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation
        );
        return $"{signingInput}.{BinaryTextEncoding.EncodeToString(signature, BinaryTextFormat.Base64UrlStrict)}";
    }

    private static Dictionary<string, object> CreateEcJwk(ECDsa ecdsa, bool includePrivate)
    {
        var parameters = ecdsa.ExportParameters(includePrivateParameters: includePrivate);
        var jwk = new Dictionary<string, object>
        {
            ["kty"] = "EC",
            ["crv"] = "P-256",
            ["x"] = BinaryTextEncoding.EncodeToString(
                parameters.Q.X!,
                BinaryTextFormat.Base64UrlStrict
            ),
            ["y"] = BinaryTextEncoding.EncodeToString(
                parameters.Q.Y!,
                BinaryTextFormat.Base64UrlStrict
            ),
        };
        if (includePrivate)
            jwk["d"] = BinaryTextEncoding.EncodeToString(
                parameters.D!,
                BinaryTextFormat.Base64UrlStrict
            );
        return jwk;
    }

    private static Dictionary<string, object> CreatePayload(DateTimeOffset? issuedAt = null) =>
        new()
        {
            ["htm"] = HttpMethod,
            ["htu"] = HttpUri,
            ["iat"] = (issuedAt ?? StartTime).ToUnixTimeSeconds(),
            ["jti"] = "jti-1",
        };

    private void AssertRejected(
        string proof,
        DPoPProofValidationParameters parameters,
        string expectedFragment
    )
    {
        var result = ProofService.ValidateProof(proof, parameters);

        Assert.False(result.IsValid);
        Assert.Null(result.Proof);
        Assert.Equal(DPoPValidationFailureCodes.InvalidProof, result.FailureCode);
        Assert.Contains(expectedFragment, result.FailureReason, StringComparison.Ordinal);
    }

    #endregion

    #region CreateProofAsync Tests

    [Theory]
    [InlineData("ES256")]
    [InlineData("PS256")]
    public async Task CreateProofAsync_WhenValidated_RoundTripsWithThumbprint(string algorithmName)
    {
        var credentials = CreateCredentials(algorithmName);

        var proof = await CreateProofAsync(
            credentials,
            new DPoPProofTestOptions { Nonce = "server-nonce" },
            CancellationToken.None
        );

        var validation = ProofService.ValidateProof(proof, CreateParameters());

        Assert.True(validation.IsValid, validation.FailureReason);
        var result = validation.Proof;
        var header = DecodeSegment(proof, 0);
        var expectedJwk = new Jwk.JsonWebKey(header.GetProperty("jwk"));
        Assert.Equal(algorithmName, result.Algorithm);
        Assert.Equal(expectedJwk.ComputeThumbprint(), result.JwkThumbprint);
        Assert.Equal("server-nonce", result.Nonce);
        Assert.Equal(StartTime, result.IssuedAt);
        Assert.False(string.IsNullOrEmpty(result.Jti));
    }

    [Fact]
    public async Task CreateProofAsync_WhenCalled_EmitsDPoPHeaderAndClaims()
    {
        var proof = await CreateProofAsync(
            CreateCredentials("ES256"),
            new DPoPProofTestOptions
            {
                HttpUri = "https://op.test/token?x=1#frag",
                AccessToken = "access-token",
            },
            CancellationToken.None
        );

        var header = DecodeSegment(proof, 0);
        var payload = DecodeSegment(proof, 1);
        Assert.Equal("dpop+jwt", header.GetProperty("typ").GetString());
        Assert.Equal("ES256", header.GetProperty("alg").GetString());
        Assert.False(header.TryGetProperty("kid", out _));
        Assert.False(header.GetProperty("jwk").TryGetProperty("d", out _));
        Assert.Equal(HttpMethod, payload.GetProperty("htm").GetString());
        Assert.Equal(HttpUri, payload.GetProperty("htu").GetString());
        Assert.Equal(StartTime.ToUnixTimeSeconds(), payload.GetProperty("iat").GetInt64());
        Assert.Equal(
            BinaryTextEncoding.EncodeToString(
                SHA256.HashData(SecureEncoding.ASCII.GetBytes("access-token")),
                BinaryTextFormat.Base64UrlStrict
            ),
            payload.GetProperty("ath").GetString()
        );
        Assert.False(payload.TryGetProperty("nonce", out _));
    }

    [Fact]
    public async Task CreateProofAsync_WhenTheUriHasUserInfo_LeavesItOutOfHtu()
    {
        var proof = await CreateProofAsync(
            CreateCredentials(AlgorithmNames.DigitalSignature.EcdsaSha256),
            new DPoPProofTestOptions
            {
                HttpUri = "https://user:pass@api.example/orders?page=2#top",
            },
            CancellationToken.None
        );

        var payload = DecodeSegment(proof, 1);
        var htu = payload.GetProperty(JoseClaimNames.Payload.Htu).GetString();
        Assert.DoesNotContain("user:pass", htu, StringComparison.Ordinal);
        Assert.Equal("https://api.example/orders", htu);
    }

    [Fact]
    public async Task CreateProofAsync_WhenCalledTwice_UsesUniqueJti()
    {
        var credentials = CreateCredentials("ES256");

        var firstProof = await CreateProofAsync(
            credentials,
            new DPoPProofTestOptions(),
            CancellationToken.None
        );
        var secondProof = await CreateProofAsync(
            credentials,
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        var first = DecodeSegment(firstProof, 1).GetProperty("jti").GetString();
        var second = DecodeSegment(secondProof, 1).GetProperty("jti").GetString();

        Assert.NotEqual(first, second);
    }

    [Fact]
    public async Task CreateProofAsync_WhenSymmetricKey_Throws()
    {
        Assert.True(AlgorithmCollection.TryGetSignatureAlgorithm("HS256", out var algorithm));
        var secretKey = SecretKeyFactory.CreateSymmetric(
            new KeyMetadata { KeyId = "hmac" },
            RandomNumberGenerator.GetBytes(32)
        );

        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await CreateProofAsync(
                new JoseSigningCredentials(secretKey, algorithm),
                new DPoPProofTestOptions(),
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task CreateProofAsync_WhenRelativeUri_Throws()
    {
        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await CreateProofAsync(
                CreateCredentials("ES256"),
                new DPoPProofTestOptions { HttpUri = "/token" },
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task CreateProofAsync_WhenAccessTokenIsNotAscii_Throws()
    {
        await Assert.ThrowsAnyAsync<ArgumentException>(async () =>
            await CreateProofAsync(
                CreateCredentials("ES256"),
                new DPoPProofTestOptions { AccessToken = "accéss-token" },
                CancellationToken.None
            )
        );
    }

    #endregion

    #region ValidateProof Tests

    [Fact]
    public async Task ValidateProof_WhenAccessTokenMatches_Succeeds()
    {
        var proof = await CreateProofAsync(
            CreateCredentials("ES256"),
            new DPoPProofTestOptions { AccessToken = "access-token" },
            CancellationToken.None
        );

        var result = ProofService.ValidateProof(
            proof,
            CreateParameters(accessToken: "access-token")
        );

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Fact]
    public async Task ValidateProof_WhenAccessTokenDiffers_Fails()
    {
        var proof = await CreateProofAsync(
            CreateCredentials("ES256"),
            new DPoPProofTestOptions { AccessToken = "access-token" },
            CancellationToken.None
        );

        AssertRejected(proof, CreateParameters(accessToken: "other-token"), "'ath'");
    }

    [Fact]
    public async Task ValidateProof_WhenAccessTokenIsNotAscii_Fails()
    {
        var proof = await CreateProofAsync(
            CreateCredentials("ES256"),
            new DPoPProofTestOptions { AccessToken = "acc?ss-token" },
            CancellationToken.None
        );

        AssertRejected(proof, CreateParameters(accessToken: "accéss-token"), "'ath'");
    }

    [Fact]
    public async Task ValidateProof_WhenRequestUriHasQuery_IgnoresIt()
    {
        var proof = await CreateProofAsync(
            CreateCredentials("ES256"),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        var result = ProofService.ValidateProof(
            proof,
            CreateParameters(httpUri: "https://op.test/token?x=1")
        );

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Fact]
    public async Task ValidateProof_WhenMethodDiffers_Fails()
    {
        var proof = await CreateProofAsync(
            CreateCredentials("ES256"),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        AssertRejected(proof, CreateParameters(httpMethod: "GET"), "'htm'");
    }

    [Fact]
    public async Task ValidateProof_WhenUriDiffers_Fails()
    {
        var proof = await CreateProofAsync(
            CreateCredentials("ES256"),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        AssertRejected(proof, CreateParameters(httpUri: "https://op.test/other"), "'htu'");
    }

    [Fact]
    public async Task ValidateProof_WhenTheProofIsForAUriWithUserInfo_Succeeds()
    {
        const string httpUri = "https://user:pass@op.test/token?x=1";
        var proof = await CreateProofAsync(
            CreateCredentials(AlgorithmNames.DigitalSignature.EcdsaSha256),
            new DPoPProofTestOptions { HttpUri = httpUri },
            CancellationToken.None
        );

        var result = ProofService.ValidateProof(proof, CreateParameters(httpUri: httpUri));

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Theory]
    [InlineData("https://user:pass@op.test/token")]
    [InlineData("https://user@op.test/token")]
    [InlineData("https://@op.test/token")]
    public void ValidateProof_WhenTheHtuHasUserInfo_Fails(string htu)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var header = new Dictionary<string, object>
        {
            [JoseClaimNames.Header.Typ] = JoseTokenTypes.DPoPJwt,
            [JoseClaimNames.Header.Alg] = AlgorithmNames.DigitalSignature.EcdsaSha256,
            [JoseClaimNames.Header.Jwk] = CreateEcJwk(ecdsa, includePrivate: false),
        };
        var payload = CreatePayload();
        payload[JoseClaimNames.Payload.Htu] = htu;

        AssertRejected(
            BuildEs256Proof(ecdsa, header, payload),
            CreateParameters(),
            "The DPoP proof 'htu' claim must not carry userinfo."
        );
    }

    [Fact]
    public async Task ValidateProof_WhenAlgorithmNotAllowed_Fails()
    {
        var proof = await CreateProofAsync(
            CreateCredentials("PS256"),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        AssertRejected(proof, CreateParameters(allowedAlgorithms: "ES256"), "'alg'");
    }

    [Fact]
    public async Task ValidateProof_WhenTheAllowedAlgorithmDiffersOnlyInCase_Fails()
    {
        var proof = await CreateProofAsync(
            CreateCredentials("ES256"),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );

        AssertRejected(proof, CreateParameters(allowedAlgorithms: "es256"), "'alg'");
    }

    [Theory]
    [InlineData(-61)]
    [InlineData(61)]
    public void ValidateProof_WhenOutsideLifetime_Fails(int offsetSeconds)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var header = new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = CreateEcJwk(ecdsa, includePrivate: false),
        };
        var payload = CreatePayload(issuedAt: StartTime.AddSeconds(-offsetSeconds));

        var proof = BuildEs256Proof(ecdsa, header, payload);
        AssertRejected(proof, CreateParameters(), "'iat'");
    }

    [Theory]
    [InlineData(-60)]
    [InlineData(60)]
    public void ValidateProof_WhenAtTheEdgeOfTheLifetime_Succeeds(int offsetSeconds)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var header = new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = CreateEcJwk(ecdsa, includePrivate: false),
        };
        var payload = CreatePayload(issuedAt: StartTime.AddSeconds(-offsetSeconds));

        var proof = BuildEs256Proof(ecdsa, header, payload);

        var result = ProofService.ValidateProof(proof, CreateParameters());

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Fact]
    public void ValidateProof_WhenTheLifetimeIsNegative_ThrowsBeforeReadingTheProof()
    {
        var parameters = new DPoPProofValidationParameters
        {
            HttpMethod = HttpMethod,
            HttpUri = HttpUri,
            AllowedAlgorithms = [AlgorithmNames.DigitalSignature.EcdsaSha256],
            Lifetime = TimeSpan.FromTicks(-1),
        };

        // The proof isn't a compact JWS, so a result rather than an exception would show the proof was read first.
        var exception = Assert.Throws<ArgumentException>(() =>
            ProofService.ValidateProof("not-a-proof", parameters)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.StartsWith("The DPoP proof lifetime must not be negative.", exception.Message);
    }

    [Fact]
    public async Task ValidateProof_WhenTheLifetimeIsZeroAndTheProofIsOfNow_Succeeds()
    {
        var credentials = CreateCredentials(AlgorithmNames.DigitalSignature.EcdsaSha256);
        var proof = await CreateProofAsync(
            credentials,
            new DPoPProofTestOptions(),
            CancellationToken.None
        );
        var parameters = new DPoPProofValidationParameters
        {
            HttpMethod = HttpMethod,
            HttpUri = HttpUri,
            AllowedAlgorithms = [AlgorithmNames.DigitalSignature.EcdsaSha256],
            Lifetime = TimeSpan.Zero,
        };

        var result = ProofService.ValidateProof(proof, parameters);

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Theory]
    [InlineData("proofJwt")]
    [InlineData("parameters")]
    public void ValidateProof_WhenAnArgumentIsNull_ThrowsNamingIt(string paramName)
    {
        var proofJwt = paramName == "proofJwt" ? null : "not-a-proof";
        var parameters = paramName == "parameters" ? null : CreateParameters();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            ProofService.ValidateProof(proofJwt!, parameters!)
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Fact]
    public async Task ValidateProof_WhenLifetimeIsTimeSpanMaxValue_Succeeds()
    {
        var credentials = CreateCredentials("ES256");
        var proof = await CreateProofAsync(
            credentials,
            new DPoPProofTestOptions(),
            CancellationToken.None
        );
        var parameters = new DPoPProofValidationParameters
        {
            HttpMethod = HttpMethod,
            HttpUri = HttpUri,
            AllowedAlgorithms = ["ES256"],
            Lifetime = TimeSpan.MaxValue,
        };

        var result = ProofService.ValidateProof(proof, parameters);

        Assert.True(result.IsValid, result.FailureReason);
    }

    [Fact]
    public async Task ValidateProof_WhenSignatureTampered_Fails()
    {
        var proof = await CreateProofAsync(
            CreateCredentials("ES256"),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );
        var lastDot = proof.LastIndexOf('.');
        var signature = proof[(lastDot + 1)..];
        var tampered = proof[..(lastDot + 1)] + (signature[0] == 'A' ? 'B' : 'A') + signature[1..];

        AssertRejected(tampered, CreateParameters(), "signature");
    }

    // The signature segment is read from the proof, so one that is not base64url is a signature the proof does not
    // carry.
    [Theory]
    [InlineData("!!!!")]
    [InlineData("AAAAA")]
    [InlineData("AA==")]
    public async Task ValidateProof_WhenSignatureIsNotBase64Url_Fails(string signature)
    {
        var proof = await CreateProofAsync(
            CreateCredentials("ES256"),
            new DPoPProofTestOptions(),
            CancellationToken.None
        );
        var lastDot = proof.LastIndexOf('.');

        AssertRejected(proof[..(lastDot + 1)] + signature, CreateParameters(), "signature");
    }

    [Theory]
    [InlineData("not-a-jwt")]
    [InlineData("a.b.c.d.e")]
    [InlineData("!!!.@@@.###")]
    public void ValidateProof_WhenMalformed_Fails(string proof)
    {
        var result = ProofService.ValidateProof(proof, CreateParameters());

        Assert.False(result.IsValid);
        Assert.Equal(DPoPValidationFailureCodes.InvalidProof, result.FailureCode);
    }

    // Each header is the base64url of a JSON object with a string whose "?" is the byte 0xFF, which is not UTF-8:
    // {"typ":"?"} and {"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"?"}}.
    [Theory]
    [InlineData("eyJ0eXAiOiL_In0")]
    [InlineData("eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6Iv8ifX0")]
    public void ValidateProof_WhenAHeaderStringIsNotUtf8_Fails(string encodedHeader)
    {
        AssertRejected($"{encodedHeader}.e30.AAAA", CreateParameters(), "could not be decoded");
    }

    // Each header is the base64url of a JSON object that escapes a UTF-16 surrogate that is not half of a pair:
    // {"typ":"\ud800"}, {"\ud800":1,"typ":"dpop+jwt"} and {"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"\udc00"}}.
    [Theory]
    [InlineData("eyJ0eXAiOiJcdWQ4MDAifQ")]
    [InlineData("eyJcdWQ4MDAiOjEsInR5cCI6ImRwb3Arand0In0")]
    [InlineData("eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6Ilx1ZGMwMCJ9fQ")]
    public void ValidateProof_WhenAHeaderEscapesAnUnpairedSurrogate_Fails(string encodedHeader)
    {
        AssertRejected($"{encodedHeader}.e30.AAAA", CreateParameters(), "could not be decoded");
    }

    // Each header is one of those above with the pair "\ud83d\ude00" in place of its unpaired escape, so it is decoded
    // and a later check refuses it: {"typ":"\ud83d\ude00"}, {"\ud83d\ude00":1,"typ":"dpop+jwt"} and
    // {"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"\ud83d\ude00"}}.
    [Theory]
    [InlineData("eyJ0eXAiOiJcdWQ4M2RcdWRlMDAifQ", "'typ'")]
    [InlineData("eyJcdWQ4M2RcdWRlMDAiOjEsInR5cCI6ImRwb3Arand0In0", "'alg'")]
    [InlineData(
        "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6Ilx1ZDgzZFx1ZGUwMCJ9fQ",
        "'jwk'"
    )]
    public void ValidateProof_WhenAHeaderEscapesASurrogatePair_FailsALaterCheck(
        string encodedHeader,
        string expectedFragment
    )
    {
        AssertRejected($"{encodedHeader}.e30.AAAA", CreateParameters(), expectedFragment);
    }

    [Fact]
    public void ValidateProof_WhenWrongTyp_Fails()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var header = new Dictionary<string, object>
        {
            ["typ"] = "JWT",
            ["alg"] = "ES256",
            ["jwk"] = CreateEcJwk(ecdsa, includePrivate: false),
        };

        AssertRejected(
            BuildEs256Proof(ecdsa, header, CreatePayload()),
            CreateParameters(),
            "'typ'"
        );
    }

    [Fact]
    public void ValidateProof_WhenCritHeader_Fails()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var header = new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = CreateEcJwk(ecdsa, includePrivate: false),
            ["crit"] = new[] { "exp" },
        };

        AssertRejected(
            BuildEs256Proof(ecdsa, header, CreatePayload()),
            CreateParameters(),
            "'crit'"
        );
    }

    [Fact]
    public void ValidateProof_WhenJwkHasPrivateKey_Fails()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var header = new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = CreateEcJwk(ecdsa, includePrivate: true),
        };

        AssertRejected(
            BuildEs256Proof(ecdsa, header, CreatePayload()),
            CreateParameters(),
            "private key material"
        );
    }

    [Fact]
    public void ValidateProof_WhenUnknownKeyTypeCarriesPrivateMember_ReportsUnsupportedKeyType()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var header = new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = new Dictionary<string, object> { ["kty"] = "XYZ", ["d"] = "AAAA" },
        };

        AssertRejected(
            BuildEs256Proof(ecdsa, header, CreatePayload()),
            CreateParameters(),
            "'XYZ' is not supported"
        );
    }

    [Theory]
    [InlineData("""{"crv":"P-256","x":"AA","y":"AA"}""")]
    [InlineData("""{"kty":1,"crv":"P-256","x":"AA","y":"AA"}""")]
    [InlineData("""{"kty":"","crv":"P-256","x":"AA","y":"AA"}""")]
    public void ValidateProof_WhenJwkKeyTypeIsMissingNotAStringOrEmpty_Fails(string jwkJson)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var header = new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = JsonElement.Parse(jwkJson),
        };
        var payload = CreatePayload();
        var proof = BuildEs256Proof(ecdsa, header, payload);
        var parameters = CreateParameters();

        AssertRejected(proof, parameters, "is not a valid JSON Web Key");
    }

    [Theory]
    [InlineData("\"AAAA\"")]
    [InlineData("1")]
    [InlineData("[]")]
    public void ValidateProof_WhenJwkIsNotAnObject_Fails(string jwkJson)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var header = new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = JsonElement.Parse(jwkJson),
        };

        AssertRejected(
            BuildEs256Proof(ecdsa, header, CreatePayload()),
            CreateParameters(),
            "missing the 'jwk' header"
        );
    }

    [Fact]
    public void ValidateProof_WhenSymmetricAlgorithmAllowed_StillFails()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var header = new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "HS256",
            ["jwk"] = CreateEcJwk(ecdsa, includePrivate: false),
        };

        AssertRejected(
            BuildEs256Proof(ecdsa, header, CreatePayload()),
            CreateParameters(allowedAlgorithms: "HS256"),
            "'alg'"
        );
    }

    [Fact]
    public void ValidateProof_WhenAlgorithmDoesNotMatchKeyType_Fails()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var header = new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "PS256",
            ["jwk"] = CreateEcJwk(ecdsa, includePrivate: false),
        };

        AssertRejected(
            BuildEs256Proof(ecdsa, header, CreatePayload()),
            CreateParameters(),
            "does not match"
        );
    }

    [Fact]
    public void ValidateProof_WhenRsaKeyTooSmall_Fails()
    {
        using var rsa = RSA.Create(1024);
        var parameters = rsa.ExportParameters(includePrivateParameters: false);
        var header = new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "RS256",
            ["jwk"] = new Dictionary<string, object>
            {
                ["kty"] = "RSA",
                ["n"] = BinaryTextEncoding.EncodeToString(
                    parameters.Modulus!,
                    BinaryTextFormat.Base64UrlStrict
                ),
                ["e"] = BinaryTextEncoding.EncodeToString(
                    parameters.Exponent!,
                    BinaryTextFormat.Base64UrlStrict
                ),
            },
        };
        var encodedHeader = BinaryTextEncoding.EncodeToString(
            JsonSerializer.SerializeToUtf8Bytes(header),
            BinaryTextFormat.Base64UrlStrict
        );
        var encodedPayload = BinaryTextEncoding.EncodeToString(
            JsonSerializer.SerializeToUtf8Bytes(CreatePayload()),
            BinaryTextFormat.Base64UrlStrict
        );
        var signingInput = $"{encodedHeader}.{encodedPayload}";
        var signature = rsa.SignData(
            SecureEncoding.ASCII.GetBytes(signingInput),
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        var proof =
            $"{signingInput}.{BinaryTextEncoding.EncodeToString(signature, BinaryTextFormat.Base64UrlStrict)}";

        AssertRejected(proof, CreateParameters(allowedAlgorithms: "RS256"), "key size");
    }

    // .NET's RSA import throws IndexOutOfRangeException for an RSA key whose exponent is empty, which the RSA
    // projection refuses first, so the proof fails as one whose key is not a valid public key.
    [Fact]
    public void ValidateProof_WhenTheRsaJwkHasAnEmptyExponent_Fails()
    {
        using var rsa = RSA.Create(2048);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var parameters = rsa.ExportParameters(includePrivateParameters: false);
        Assert.NotNull(parameters.Modulus);
        var header = new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "RS256",
            ["jwk"] = new Dictionary<string, object>
            {
                ["kty"] = "RSA",
                ["n"] = BinaryTextEncoding.EncodeToString(
                    parameters.Modulus,
                    BinaryTextFormat.Base64UrlStrict
                ),
                ["e"] = "",
            },
        };

        // The key is refused before the signature is checked, so any signature serves.
        AssertRejected(
            BuildEs256Proof(ecdsa, header, CreatePayload()),
            CreateParameters(allowedAlgorithms: "RS256"),
            "is not a valid public key"
        );
    }

    [Fact]
    public void ValidateProof_WhenJtiMissing_Fails()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var header = new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = CreateEcJwk(ecdsa, includePrivate: false),
        };
        var payload = CreatePayload();
        payload.Remove("jti");

        AssertRejected(BuildEs256Proof(ecdsa, header, payload), CreateParameters(), "'jti'");
    }

    #endregion
}
