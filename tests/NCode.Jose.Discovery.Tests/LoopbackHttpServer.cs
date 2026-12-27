// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using NCode.Buffers;

namespace NCode.Jose.Discovery.Tests;

/// <summary>
/// Serves fixed documents over plain <c>http</c> on a free loopback port, for the tests of a source that opts into
/// loopback <c>http</c>, and counts the requests it receives.
/// </summary>
public sealed class LoopbackHttpServer : IAsyncDisposable
{
    /// <summary>
    /// The number of requests the server received, read and written atomically.
    /// </summary>
    private int requestCount;

    /// <summary>
    /// Starts the server on a free loopback port.
    /// </summary>
    public LoopbackHttpServer()
    {
        var port = GetFreePort();
        Origin = $"http://127.0.0.1:{port}";
        Listener = new HttpListener();
        Listener.Prefixes.Add($"{Origin}/");
        Listener.Start();
        Serving = ServeAsync(Stopping.Token).AsTask();
    }

    /// <summary>
    /// Gets the origin of the server, <c>http://127.0.0.1:&lt;port&gt;</c>, without a trailing slash.
    /// </summary>
    public string Origin { get; }

    /// <summary>
    /// Gets the number of requests the server received.
    /// </summary>
    public int RequestCount => Volatile.Read(ref requestCount);

    /// <summary>
    /// Gets the listener that receives the requests.
    /// </summary>
    private HttpListener Listener { get; }

    /// <summary>
    /// Gets the loop that answers the requests until the listener stops or the server is disposed.
    /// </summary>
    private Task Serving { get; }

    /// <summary>
    /// Gets the source of the token that stops the loop when the server is disposed.
    /// </summary>
    private CancellationTokenSource Stopping { get; } = new();

    /// <summary>
    /// Gets the document of each path, with its media type.
    /// </summary>
    private ConcurrentDictionary<string, (string Body, string MediaType)> Documents { get; } =
        new(StringComparer.Ordinal);

    /// <summary>
    /// Serves a document at a path; any other path answers <c>404</c>.
    /// </summary>
    /// <param name="path">The path, such as <c>/jwks</c>.</param>
    /// <param name="body">The body of the document.</param>
    /// <param name="mediaType">The media type of the body.</param>
    public void Serve(string path, string body, string mediaType) =>
        Documents[path] = (body, mediaType);

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        await Stopping.CancelAsync();
        Listener.Stop();
        Listener.Close();
        await Serving;
        Stopping.Dispose();
    }

    /// <summary>
    /// Answers each request with the document of its path until the listener stops or the token is canceled.
    /// </summary>
    /// <param name="cancellationToken">The token that stops the loop.</param>
    /// <returns>A task that completes once the loop stops.</returns>
    private async ValueTask ServeAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            HttpListenerContext context;
            try
            {
                context = await Listener.GetContextAsync();
            }
            catch (Exception exception)
                when (exception
                        is HttpListenerException
                            or ObjectDisposedException
                            or InvalidOperationException
                )
            {
                return;
            }

            Interlocked.Increment(ref requestCount);
            var response = context.Response;
            var path = context.Request.Url?.AbsolutePath ?? string.Empty;
            if (Documents.TryGetValue(path, out var document))
            {
                var bytes = SecureEncoding.UTF8.GetBytes(document.Body);
                response.StatusCode = (int)HttpStatusCode.OK;
                response.ContentType = document.MediaType;
                response.ContentLength64 = bytes.Length;
                await response.OutputStream.WriteAsync(bytes, cancellationToken);
            }
            else
            {
                response.StatusCode = (int)HttpStatusCode.NotFound;
            }

            response.Close();
        }
    }

    /// <summary>
    /// Finds a loopback port no listener holds.
    /// </summary>
    /// <returns>The port.</returns>
    private static int GetFreePort()
    {
        using var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        return ((IPEndPoint)probe.LocalEndpoint).Port;
    }
}
