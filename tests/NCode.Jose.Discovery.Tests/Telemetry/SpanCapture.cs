// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using System.Diagnostics;

namespace NCode.Jose.Discovery.Tests.Telemetry;

/// <summary>
/// Collects the spans that the named activity sources stop while it listens, and starts a parent activity that stays
/// current until it is disposed, so a test reads only the spans of its own operations.
/// </summary>
// This class has a copy in each of the test projects NCode.Jwt.Tests, NCode.Jwt.SdJwt.Tests,
// NCode.Jose.Discovery.Tests, NCode.Cose.Tests and NCode.Cwt.Tests, none of which references another. A change to
// one copy is made to all five.
internal sealed class SpanCapture : IDisposable
{
    /// <summary>
    /// Initializes a new instance of the <see cref="SpanCapture"/> class, which listens to the named activity sources
    /// and starts the parent activity.
    /// </summary>
    /// <param name="sourceNames">The names of the activity sources to listen to.</param>
    public SpanCapture(params string[] sourceNames)
    {
        Listener = new ActivityListener
        {
            ShouldListenTo = source => sourceNames.Contains(source.Name),
            Sample = (ref ActivityCreationOptions<ActivityContext> _) =>
                ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = Stopped.Enqueue,
        };
        ActivitySource.AddActivityListener(Listener);
        Parent = new Activity("NCode.Jose.Discovery.Tests").Start();
    }

    /// <summary>
    /// Gets the parent activity, the current activity until the capture is disposed.
    /// </summary>
    public Activity Parent { get; }

    /// <summary>
    /// Gets the spans stopped while the capture listens.
    /// </summary>
    private ConcurrentQueue<Activity> Stopped { get; } = new();

    /// <summary>
    /// Gets the listener of the named activity sources.
    /// </summary>
    private ActivityListener Listener { get; }

    /// <summary>
    /// Gets the one span of the given name directly under the given activity.
    /// </summary>
    /// <param name="parent">The activity the span must be a child of.</param>
    /// <param name="name">The name of the span.</param>
    /// <returns>The span.</returns>
    public Activity Single(Activity parent, string name) =>
        Assert.Single(Stopped, span =>
            span.ParentSpanId == parent.SpanId && span.OperationName == name
        );

    /// <summary>
    /// Stops the parent activity and the listener.
    /// </summary>
    public void Dispose()
    {
        Parent.Stop();
        Listener.Dispose();
    }
}
