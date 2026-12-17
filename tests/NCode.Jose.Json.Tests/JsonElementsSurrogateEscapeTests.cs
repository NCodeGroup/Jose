// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Text.Json;
using NCode.Buffers;

namespace NCode.Jose.Json.Tests;

public class JsonElementsSurrogateEscapeTests
{
    private sealed class Segment : ReadOnlySequenceSegment<byte>
    {
        public Segment(ReadOnlyMemory<byte> memory) => Memory = memory;

        public Segment Append(ReadOnlyMemory<byte> memory)
        {
            var next = new Segment(memory) { RunningIndex = RunningIndex + Memory.Length };
            Next = next;
            return next;
        }
    }

    // Splits the bytes in two at the offset, so an escape can straddle the two segments.
    private static ReadOnlySequence<byte> CreateSequence(byte[] bytes, int split)
    {
        var head = new Segment(bytes.AsMemory(0, split));
        var tail = head.Append(bytes.AsMemory(split));
        return new ReadOnlySequence<byte>(head, 0, tail, tail.Memory.Length);
    }

    // Reads every property name and string of the element, as a reader of the JSON may.
    private static void ReadEveryString(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject())
                {
                    _ = property.Name;
                    ReadEveryString(property.Value);
                }

                break;

            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                    ReadEveryString(item);

                break;

            case JsonValueKind.String:
                _ = element.GetString();
                break;
        }
    }

    // Asserts the answer for the bytes whole, as one segment, and split in two at every offset.
    private static void AssertAnswer(bool expected, byte[] bytes)
    {
        Assert.Equal(expected, JsonElements.HasUnpairedSurrogateEscape(bytes));
        Assert.Equal(
            expected,
            JsonElements.HasUnpairedSurrogateEscape(new ReadOnlySequence<byte>(bytes))
        );
        for (var split = 1; split < bytes.Length; split++)
        {
            var sequence = CreateSequence(bytes, split);
            Assert.Equal(expected, JsonElements.HasUnpairedSurrogateEscape(sequence));
        }
    }

    #region HasUnpairedSurrogateEscape Tests

    // Each text parses, and a read of its strings throws, since one escapes a surrogate that is not half of a pair.
    [Theory]
    [InlineData("""{"a":"\ud800"}""")]
    [InlineData("""{"a":"\uDBFF"}""")]
    [InlineData("""{"a":"\udc00"}""")]
    [InlineData("""{"a":"x\ude00\ud83d"}""")]
    [InlineData("""{"a":"\ud800\u0041"}""")]
    [InlineData("""{"a":"\ud800\ud800"}""")]
    [InlineData("""{"a":"\ud800A\udc00"}""")]
    [InlineData("""{"a":"\ud800\\udc00"}""")]
    [InlineData("""{"\ud800":1}""")]
    [InlineData("""["\\\udfff"]""")]
    public void HasUnpairedSurrogateEscape_WhenASurrogateIsNotHalfOfAPair_ReturnsTrue(string json)
    {
        var bytes = SecureEncoding.UTF8.GetBytes(json);

        Assert.Throws<InvalidOperationException>(() => ReadEveryString(JsonElement.Parse(bytes)));
        AssertAnswer(expected: true, bytes);
    }

    // Each text parses, and a read of its strings succeeds.
    [Theory]
    [InlineData("""{"a":"\ud83d\ude00"}""")]
    [InlineData("""{"a":"\uD83D\uDE00\uDBFF\uDFFF"}""")]
    [InlineData("""{"a":"\\ud800"}""")]
    [InlineData("""{"a":"\u0041\n\"\\\/\ud7ff\ue000"}""")]
    [InlineData("""{"\ud83d\ude00":"plain"}""")]
    [InlineData("""[1,true,null,{},"x"]""")]
    public void HasUnpairedSurrogateEscape_WhenEverySurrogateIsHalfOfAPair_ReturnsFalse(string json)
    {
        var bytes = SecureEncoding.UTF8.GetBytes(json);

        ReadEveryString(JsonElement.Parse(bytes));
        AssertAnswer(expected: false, bytes);
    }

    #endregion
}
