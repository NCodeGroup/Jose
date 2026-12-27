// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NCode.Buffers;
using NCode.Jose.Discovery.Transport;
using Polly.Timeout;

namespace NCode.Jose.Discovery.Tests.Transport;

/// <summary>
/// Provides unit tests for the <see cref="DocumentFetcher"/> class and its request and answer types.
/// </summary>
public class DocumentFetcherTests : IAsyncLifetime
{
    private const string KeySetJson = """{"keys":[]}""";

    private static Uri Address { get; } = new("https://issuer.example/jwks?tenant=1");

    private DiscoveryOptions Settings { get; } = new();
    private FakeTimeProvider Time { get; } = new();
    private StubHttpMessageHandler DefaultStub { get; } = new();
    private StubHttpMessageHandler PrivateStub { get; } = new();
    private ServiceProvider Services { get; }
    private DocumentFetcher Fetcher { get; }

    public DocumentFetcherTests()
    {
        var services = new ServiceCollection();
        services
            .AddHttpClient(DiscoveryHttpClientNames.Default)
            .ConfigurePrimaryHttpMessageHandler(() => DefaultStub);
        services
            .AddHttpClient(DiscoveryHttpClientNames.PrivateNetwork)
            .ConfigurePrimaryHttpMessageHandler(() => PrivateStub);
        Services = services.BuildServiceProvider();

        var factory = Services.GetRequiredService<IHttpClientFactory>();
        var optionsAccessor = new OptionsWrapper<DiscoveryOptions>(Settings);
        Fetcher = new DocumentFetcher(factory, optionsAccessor, Time);
    }

    /// <inheritdoc />
    public Task InitializeAsync() => Task.CompletedTask;

    /// <inheritdoc />
    public async Task DisposeAsync()
    {
        await Services.DisposeAsync();
        DefaultStub.Dispose();
        PrivateStub.Dispose();
    }

    private static DocumentRequest CreateRequest(
        string? etag = null,
        bool allowPrivateNetwork = false
    )
    {
        string[] mediaTypes = [DiscoveryMediaTypes.JwkSet, DiscoveryMediaTypes.Json];
        return new DocumentRequest(Address, allowPrivateNetwork, mediaTypes, etag);
    }

    private static HttpResponseMessage CreateResponse(string body, string? contentType)
    {
        var content = new StringContent(body, SecureEncoding.UTF8);
        content.Headers.ContentType = contentType is null
            ? null
            : MediaTypeHeaderValue.Parse(contentType);
        return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
    }

    private static HttpResponseMessage CreateStatus(HttpStatusCode status)
    {
        return new HttpResponseMessage(status);
    }

    /// <summary>
    /// Creates the response with the given redirect status and, when given, the Location header.
    /// </summary>
    /// <param name="status">The status code of the response.</param>
    /// <param name="location">The value of the Location header, or <see langword="null"/> for none.</param>
    /// <returns>The response.</returns>
    private static HttpResponseMessage CreateRedirect(HttpStatusCode status, string? location)
    {
        var response = new HttpResponseMessage(status);
        if (location is not null)
        {
            response.Headers.Location = new Uri(location, UriKind.RelativeOrAbsolute);
        }

        return response;
    }

    private async ValueTask<DiscoveryException> FetchFailureAsync(
        DocumentRequest request,
        CancellationToken cancellationToken
    )
    {
        return await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await Fetcher.FetchAsync(request, cancellationToken)
        );
    }

    #region FetchAsync Tests

    [Fact]
    public async Task FetchAsync_WhenTheAnswerIsAKeySet_ReturnsTheDocumentItsLifetimeAndETag()
    {
        var response = StubHttpMessageHandler.Json(KeySetJson);
        response.Headers.CacheControl = new CacheControlHeaderValue
        {
            MaxAge = TimeSpan.FromSeconds(7200),
        };
        response.Headers.ETag = new EntityTagHeaderValue("\"v1\"");
        DefaultStub.Enqueue(response);

        var fetched = await Fetcher.FetchAsync(CreateRequest(), CancellationToken.None);

        Assert.False(fetched.NotModified);
        Assert.Equal(JsonValueKind.Object, fetched.Content.ValueKind);
        Assert.Equal(TimeSpan.FromHours(2), fetched.Lifetime);
        Assert.Equal("\"v1\"", fetched.ETag);
        var sent = Assert.Single(DefaultStub.Requests);
        Assert.Equal(HttpMethod.Get, sent.Method);
        Assert.Equal(Address, sent.RequestUri);
        Assert.Equal("application/jwk-set+json, application/json", sent.Headers.Accept.ToString());
        Assert.Empty(sent.Headers.IfNoneMatch);
        Assert.Empty(PrivateStub.Requests);
    }

    [Fact]
    public async Task FetchAsync_WhenTheServerConfirmsTheHeldCopy_ReturnsNotModifiedWithTheETag()
    {
        DefaultStub.Enqueue(CreateStatus(HttpStatusCode.NotModified));

        var fetched = await Fetcher.FetchAsync(CreateRequest("\"v1\""), CancellationToken.None);

        Assert.True(fetched.NotModified);
        Assert.Equal("\"v1\"", fetched.ETag);
        Assert.Equal(Settings.DefaultLifetime, fetched.Lifetime);
        var sent = Assert.Single(DefaultStub.Requests);
        Assert.Equal("\"v1\"", sent.Headers.IfNoneMatch.ToString());
    }

    [Fact]
    public async Task FetchAsync_WhenThePrivateNetworkIsAllowed_UsesThePrivateNetworkClient()
    {
        PrivateStub.Enqueue(StubHttpMessageHandler.Json(KeySetJson));

        var fetched = await Fetcher.FetchAsync(
            CreateRequest(allowPrivateNetwork: true),
            CancellationToken.None
        );

        Assert.Equal(JsonValueKind.Object, fetched.Content.ValueKind);
        Assert.Single(PrivateStub.Requests);
        Assert.Empty(DefaultStub.Requests);
    }

    [Fact]
    public async Task FetchAsync_WhenTheAddressIsNotHttps_ThrowsAddressRefusedWithoutARequest()
    {
        var address = new Uri("http://issuer.example/jwks");
        string[] mediaTypes = [DiscoveryMediaTypes.JwkSet];
        var request = new DocumentRequest(address, false, mediaTypes, null);

        var exception = await FetchFailureAsync(request, CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.AddressRefused, exception.FailureCode);
        Assert.Equal(
            "The document at http://issuer.example/jwks is neither an absolute https address nor an http address on a loopback host that its source allows, without user information or a fragment.",
            exception.Message
        );
        Assert.Empty(DefaultStub.Requests);
    }

    [Fact]
    public async Task FetchAsync_WhenTheHostIsRefused_ThrowsTheRefusalsCodeAroundIt()
    {
        var refusal = new DiscoveryException("refused")
        {
            FailureCode = DiscoveryFailureCodes.AddressRefused,
        };
        var failure = new HttpRequestException("connect failed", refusal);
        DefaultStub.Enqueue((_, _) => Task.FromException<HttpResponseMessage>(failure));

        var exception = await FetchFailureAsync(CreateRequest(), CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.AddressRefused, exception.FailureCode);
        Assert.Equal(
            "The document at https://issuer.example/jwks could not be reached, as its host resolves to no address a fetch may reach.",
            exception.Message
        );
        Assert.Same(failure, exception.InnerException);
        Assert.Same(refusal, failure.InnerException);
    }

    [Fact]
    public async Task FetchAsync_WhenTheRequestFails_ThrowsFetchFailedWithoutTheQuery()
    {
        var failure = new HttpRequestException("boom");
        DefaultStub.Enqueue((_, _) => Task.FromException<HttpResponseMessage>(failure));

        var exception = await FetchFailureAsync(CreateRequest(), CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.FetchFailed, exception.FailureCode);
        Assert.Equal(
            "The document at https://issuer.example/jwks could not be fetched.",
            exception.Message
        );
        Assert.Same(failure, exception.InnerException);
    }

    [Fact]
    public async Task FetchAsync_WhenTheTimeoutsRejectTheRequest_ThrowsFetchFailedAroundATimeout()
    {
        var rejected = new TimeoutRejectedException("timed out");
        DefaultStub.Enqueue((_, _) => Task.FromException<HttpResponseMessage>(rejected));

        var exception = await FetchFailureAsync(CreateRequest(), CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.FetchFailed, exception.FailureCode);
        Assert.Equal(
            "The document at https://issuer.example/jwks gave no answer within the timeouts.",
            exception.Message
        );
        var timeout = Assert.IsType<TimeoutException>(exception.InnerException);
        Assert.Same(rejected, timeout.InnerException);
    }

    [Fact]
    public async Task FetchAsync_WhenTheAnswerIsARedirect_ThrowsRedirectRefused()
    {
        DefaultStub.Enqueue(CreateStatus(HttpStatusCode.Found));

        var exception = await FetchFailureAsync(CreateRequest(), CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.RedirectRefused, exception.FailureCode);
    }

    [Theory]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.NoContent)]
    [InlineData(HttpStatusCode.NotModified)]
    public async Task FetchAsync_WhenTheStatusIsNotAnAnswer_ThrowsFetchFailed(HttpStatusCode status)
    {
        DefaultStub.Enqueue(CreateStatus(status));

        var exception = await FetchFailureAsync(CreateRequest(), CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.FetchFailed, exception.FailureCode);
        Assert.Equal(
            $"The document at https://issuer.example/jwks answered {(int)status}.",
            exception.Message
        );
    }

    [Theory]
    [InlineData("text/html")]
    [InlineData("application/jwt")]
    [InlineData("application/json; charset=iso-8859-1")]
    [InlineData(null)]
    public async Task FetchAsync_WhenTheContentTypeIsNotAccepted_ThrowsContentTypeRefused(
        string? contentType
    )
    {
        DefaultStub.Enqueue(CreateResponse(KeySetJson, contentType));

        var exception = await FetchFailureAsync(CreateRequest(), CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.ContentTypeRefused, exception.FailureCode);
    }

    [Theory]
    [InlineData("application/json; charset=utf-8")]
    [InlineData("Application/JWK-Set+JSON; charset=\"UTF-8\"")]
    public async Task FetchAsync_WhenTheContentTypeIsAccepted_ReturnsTheDocument(string contentType)
    {
        DefaultStub.Enqueue(CreateResponse(KeySetJson, contentType));

        var fetched = await Fetcher.FetchAsync(CreateRequest(), CancellationToken.None);

        Assert.Equal(JsonValueKind.Object, fetched.Content.ValueKind);
    }

    [Fact]
    public async Task FetchAsync_WhenTheContentLengthPassesTheCap_ThrowsResponseTooLarge()
    {
        Settings.MaxResponseSizeBytes = 16;
        DefaultStub.Enqueue(StubHttpMessageHandler.Json("""{"keys":[],"padding":"0123456789"}"""));

        var exception = await FetchFailureAsync(CreateRequest(), CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.ResponseTooLarge, exception.FailureCode);
    }

    [Fact]
    public async Task FetchAsync_WhenTheBodyPassesTheCapAgainstItsContentLength_ThrowsResponseTooLarge()
    {
        Settings.MaxResponseSizeBytes = 16;
        var response = StubHttpMessageHandler.Json("""{"keys":[],"padding":"0123456789"}""");
        response.Content.Headers.ContentLength = 4;
        DefaultStub.Enqueue(response);

        var exception = await FetchFailureAsync(CreateRequest(), CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.ResponseTooLarge, exception.FailureCode);
    }

    [Theory]
    [InlineData(16L)]
    [InlineData(4L)]
    public async Task FetchAsync_WhenTheBodyIsAsLongAsTheCap_ReturnsTheDocument(long declaredLength)
    {
        // A Content-Length of 16 states the body's length; 4 understates it, so only the streamed count can refuse it.
        Settings.MaxResponseSizeBytes = 16;
        var response = StubHttpMessageHandler.Json("""{"a":"12345678"}""");
        response.Content.Headers.ContentLength = declaredLength;
        DefaultStub.Enqueue(response);

        var fetched = await Fetcher.FetchAsync(CreateRequest(), CancellationToken.None);

        Assert.Equal(JsonValueKind.Object, fetched.Content.ValueKind);
    }

    [Theory]
    [InlineData(17L)]
    [InlineData(4L)]
    public async Task FetchAsync_WhenTheBodyIsOneBytePastTheCap_ThrowsResponseTooLarge(
        long declaredLength
    )
    {
        // A Content-Length of 17 states the body's length; 4 understates it, so only the streamed count can refuse it.
        Settings.MaxResponseSizeBytes = 16;
        var response = StubHttpMessageHandler.Json("""{"a":"123456789"}""");
        response.Content.Headers.ContentLength = declaredLength;
        DefaultStub.Enqueue(response);

        var exception = await FetchFailureAsync(CreateRequest(), CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.ResponseTooLarge, exception.FailureCode);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("""{"keys":[],"keys":[]}""")]
    public async Task FetchAsync_WhenTheBodyIsNotAJsonObject_ThrowsDocumentInvalid(string body)
    {
        DefaultStub.Enqueue(StubHttpMessageHandler.Json(body));

        var exception = await FetchFailureAsync(CreateRequest(), CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.DocumentInvalid, exception.FailureCode);
    }

    // Each body escapes a UTF-16 surrogate that is not half of a pair, in a string or in a member's name.
    [Theory]
    [InlineData("""{"keys":[],"kid":"\ud800"}""")]
    [InlineData("""{"\udc00":[],"keys":[]}""")]
    public async Task FetchAsync_WhenTheBodyEscapesAnUnpairedSurrogate_ThrowsDocumentInvalid(
        string body
    )
    {
        DefaultStub.Enqueue(StubHttpMessageHandler.Json(body));

        var exception = await FetchFailureAsync(CreateRequest(), CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.DocumentInvalid, exception.FailureCode);
        Assert.Equal(
            "The document at https://issuer.example/jwks escapes a UTF-16 surrogate that is not half of a pair.",
            exception.Message
        );
    }

    // Each body is not valid UTF-8 where its '#' stands: the byte 0xFF in a string, the first byte of a two-byte
    // character alone in a member's name, or 0xFF after a padding longer than one read of the body takes.
    [Theory]
    [InlineData("""{"keys":[],"kid":"#"}""", 0xFF, 0)]
    [InlineData("""{"#":[],"keys":[]}""", 0xC3, 0)]
    [InlineData("""{"keys":[],"pad":"*","kid":"#"}""", 0xFF, 20000)]
    public async Task FetchAsync_WhenTheBodyIsNotUtf8_ThrowsDocumentInvalid(
        string json,
        int value,
        int padding
    )
    {
        var text = json.Replace("*", new string('a', padding), StringComparison.Ordinal);
        var marker = text.IndexOf('#', StringComparison.Ordinal);
        byte[] body =
        [
            .. SecureEncoding.UTF8.GetBytes(text[..marker]),
            (byte)value,
            .. SecureEncoding.UTF8.GetBytes(text[(marker + 1)..]),
        ];
        var content = new ByteArrayContent(body);
        content.Headers.ContentType = new MediaTypeHeaderValue(DiscoveryMediaTypes.JwkSet);
        DefaultStub.Enqueue(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });

        var exception = await FetchFailureAsync(CreateRequest(), CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.DocumentInvalid, exception.FailureCode);
        Assert.Equal(
            "The document at https://issuer.example/jwks is not valid UTF-8.",
            exception.Message
        );
    }

    // The body takes several reads of the stream, and its three-byte characters cross the boundaries between them.
    [Fact]
    public async Task FetchAsync_WhenTheBodyTakesSeveralReads_ReturnsTheDocument()
    {
        var value = new string('\u20AC', 9000);
        DefaultStub.Enqueue(StubHttpMessageHandler.Json($$"""{"keys":[],"a":"{{value}}"}"""));

        var fetched = await Fetcher.FetchAsync(CreateRequest(), CancellationToken.None);

        Assert.Equal(value, fetched.Content.GetProperty("a").GetString());
    }

    [Fact]
    public async Task FetchAsync_WhenTheBodyStalls_ThrowsFetchFailedAfterTheTotalTimeout()
    {
        var started = new TaskCompletionSource();
        DefaultStub.Enqueue(CreateStreamResponse(StallAsync(started)));

        var fetch = Fetcher.FetchAsync(CreateRequest(), CancellationToken.None).AsTask();
        await started.Task;
        Time.Advance(Settings.TotalTimeout);

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () => await fetch);
        Assert.Equal(DiscoveryFailureCodes.FetchFailed, exception.FailureCode);
        Assert.Equal(
            "The document at https://issuer.example/jwks gave no answer within the timeouts.",
            exception.Message
        );
        Assert.IsType<TimeoutException>(exception.InnerException);
    }

    [Fact]
    public async Task FetchAsync_WhenTheCallerCancelsWhileTheBodyStalls_ThrowsOperationCanceled()
    {
        using var cancellation = new CancellationTokenSource();
        var started = new TaskCompletionSource();
        DefaultStub.Enqueue(CreateStreamResponse(StallAsync(started)));

        var fetch = Fetcher.FetchAsync(CreateRequest(), cancellation.Token).AsTask();
        await started.Task;
        await cancellation.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await fetch);
    }

    [Fact]
    public async Task FetchAsync_WhenTheCallersTokenIsAlreadyCancelled_ThrowsOperationCanceled()
    {
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();
        DefaultStub.Enqueue(StubHttpMessageHandler.Json(KeySetJson));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await Fetcher.FetchAsync(CreateRequest(), cancellation.Token)
        );
    }

    [Fact]
    public async Task FetchAsync_WhenReadingTheBodyFails_ThrowsFetchFailedAroundTheFailure()
    {
        var failure = new IOException("connection reset");
        DefaultStub.Enqueue(CreateStreamResponse((_, _) => ValueTask.FromException<int>(failure)));

        var exception = await FetchFailureAsync(CreateRequest(), CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.FetchFailed, exception.FailureCode);
        Assert.Equal(
            "The document at https://issuer.example/jwks could not be read.",
            exception.Message
        );
        Assert.Same(failure, exception.InnerException);
    }

    [Fact]
    public async Task FetchAsync_WhenTheBodyCannotBeDecompressed_ThrowsFetchFailedAroundTheFailure()
    {
        // The primary handler decompresses a br body through a BrotliStream, as this content does.
        byte[] corrupt = [.. Enumerable.Repeat((byte)0xff, 32)];
        var decompressing = new BrotliStream(new MemoryStream(corrupt), CompressionMode.Decompress);
        var content = new StreamContent(decompressing);
        content.Headers.ContentType = MediaTypeHeaderValue.Parse(DiscoveryMediaTypes.JwkSet);
        DefaultStub.Enqueue(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });

        var exception = await FetchFailureAsync(CreateRequest(), CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.FetchFailed, exception.FailureCode);
        Assert.Equal(
            "The document at https://issuer.example/jwks could not be read.",
            exception.Message
        );
        Assert.IsType<InvalidOperationException>(exception.InnerException);
    }

    #endregion

    #region FetchContentAsync Tests

    [Fact]
    public async Task FetchContentAsync_WhenTheAnswerIsBinary_ReturnsTheBodyAsReceived()
    {
        byte[] body = [0xD2, 0x84, 0x43, 0xA1, 0x01, 0x26];
        var content = new ByteArrayContent(body);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/statuslist+cwt");
        DefaultStub.Enqueue(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });
        string[] mediaTypes = ["application/statuslist+cwt"];
        var request = new DocumentRequest(Address, false, mediaTypes, null);

        var fetched = await Fetcher.FetchContentAsync(request, CancellationToken.None);

        Assert.False(fetched.NotModified);
        Assert.Equal(body, fetched.Content.ToArray());
        var sent = Assert.Single(DefaultStub.Requests);
        Assert.Equal("application/statuslist+cwt", sent.Headers.Accept.ToString());
    }

    [Fact]
    public async Task FetchContentAsync_WhenAClientIsNamed_SendsThroughThatClient()
    {
        PrivateStub.Enqueue(StubHttpMessageHandler.Json(KeySetJson));
        var request = CreateRequest() with { ClientName = DiscoveryHttpClientNames.PrivateNetwork };

        await Fetcher.FetchContentAsync(request, CancellationToken.None);

        Assert.Single(PrivateStub.Requests);
        Assert.Empty(DefaultStub.Requests);
    }

    [Fact]
    public async Task FetchContentAsync_WhenTheRequestStatesACap_ReadsUpToItInsteadOfTheOptions()
    {
        Settings.MaxResponseSizeBytes = 16;
        DefaultStub.Enqueue(StubHttpMessageHandler.Json("""{"keys":[],"padding":"0123456789"}"""));
        var request = CreateRequest() with { MaxResponseSizeBytes = 64 };

        var fetched = await Fetcher.FetchContentAsync(request, CancellationToken.None);

        Assert.Equal(34, fetched.Content.Length);
    }

    [Fact]
    public async Task FetchContentAsync_WhenTheBodyPassesTheRequestsCap_ThrowsResponseTooLarge()
    {
        DefaultStub.Enqueue(StubHttpMessageHandler.Json("""{"keys":[],"padding":"0123456789"}"""));
        var request = CreateRequest() with { MaxResponseSizeBytes = 4 };

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await Fetcher.FetchContentAsync(request, CancellationToken.None)
        );

        Assert.Equal(DiscoveryFailureCodes.ResponseTooLarge, exception.FailureCode);
    }

    [Fact]
    public async Task FetchContentAsync_WhenRedirectsAreAllowed_FollowsTheLocationToTheAnswer()
    {
        DefaultStub.Enqueue(CreateRedirect(HttpStatusCode.Found, "/lists/1"));
        DefaultStub.Enqueue(StubHttpMessageHandler.Json(KeySetJson));
        var request = CreateRequest() with { MaxRedirects = 1 };

        var fetched = await Fetcher.FetchContentAsync(request, CancellationToken.None);

        Assert.False(fetched.NotModified);
        Assert.Equal(2, DefaultStub.Requests.Count);
        var followed = DefaultStub.Requests[1];
        Assert.Equal(new Uri("https://issuer.example/lists/1"), followed.RequestUri);
        Assert.Equal(
            "application/jwk-set+json, application/json",
            followed.Headers.Accept.ToString()
        );
    }

    [Fact]
    public async Task FetchContentAsync_WhenRedirectsPassTheLimit_ThrowsRedirectRefused()
    {
        DefaultStub.Enqueue(
            CreateRedirect(HttpStatusCode.TemporaryRedirect, "https://issuer.example/a")
        );
        DefaultStub.Enqueue(
            CreateRedirect(HttpStatusCode.TemporaryRedirect, "https://issuer.example/b")
        );
        var request = CreateRequest() with { MaxRedirects = 1 };

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await Fetcher.FetchContentAsync(request, CancellationToken.None)
        );

        Assert.Equal(DiscoveryFailureCodes.RedirectRefused, exception.FailureCode);
        Assert.Equal(
            "The document at https://issuer.example/a answered 307, a redirect that is not followed.",
            exception.Message
        );
    }

    [Theory]
    [InlineData("http://issuer.example/lists/1")]
    [InlineData("https://user@issuer.example/lists/1")]
    [InlineData("https://issuer.example/lists/1#part")]
    [InlineData(null)]
    public async Task FetchContentAsync_WhenTheRedirectNamesNoAcceptableAddress_ThrowsRedirectRefused(
        string? location
    )
    {
        DefaultStub.Enqueue(CreateRedirect(HttpStatusCode.MovedPermanently, location));
        var request = CreateRequest() with { MaxRedirects = 3 };

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await Fetcher.FetchContentAsync(request, CancellationToken.None)
        );

        Assert.Equal(DiscoveryFailureCodes.RedirectRefused, exception.FailureCode);
        Assert.Single(DefaultStub.Requests);
    }

    #endregion

    private static HttpResponseMessage CreateStreamResponse(
        Func<Memory<byte>, CancellationToken, ValueTask<int>> read
    )
    {
        var content = new StreamContent(new ScriptedStream(read));
        content.Headers.ContentType = MediaTypeHeaderValue.Parse(DiscoveryMediaTypes.JwkSet);
        return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
    }

    private static Func<Memory<byte>, CancellationToken, ValueTask<int>> StallAsync(
        TaskCompletionSource started
    )
    {
        return async (_, cancellationToken) =>
        {
            started.SetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return 0;
        };
    }

    private sealed class ScriptedStream(Func<Memory<byte>, CancellationToken, ValueTask<int>> read)
        : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default
        )
        {
            return read(buffer, cancellationToken);
        }

        public override int Read(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException();

        public override void Flush() => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) =>
            throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException();
    }
}
