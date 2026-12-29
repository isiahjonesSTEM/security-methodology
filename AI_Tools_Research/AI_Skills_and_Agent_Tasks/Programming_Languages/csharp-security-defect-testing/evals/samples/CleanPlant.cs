using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Opc.Ua;
using Opc.Ua.Client;
using Sharp7;

namespace Plant.Samples;

// Nothing in this file may be reported: plant code that checks, records and stops in a known way.
public sealed class LevelReader
{
    private readonly ISession session;
    private readonly ILogger<LevelReader> logger;

    public LevelReader(ISession session, ILogger<LevelReader> logger)
    {
        this.session = session;
        this.logger = logger;
    }

    public double? Level()
    {
        DataValue value = session.ReadValue(new NodeId("Tank.Level", 2));
        if (StatusCode.IsBad(value.StatusCode) || DateTime.UtcNow - value.SourceTimestamp > TimeSpan.FromSeconds(5))
        {
            logger.LogWarning("level is not valid: {Status}", value.StatusCode);
            return null;
        }
        return value.Value is double level ? level : null;
    }
}

public sealed class BlockReader : IDisposable
{
    private readonly S7Client client = new();
    private readonly object gate = new();

    public short ReadSpeed()
    {
        var data = new byte[2];
        lock (gate)
        {
            int answer = client.DBRead(1, 0, 2, data);
            if (answer != 0)
            {
                throw new IOException(client.ErrorText(answer));
            }
        }
        return BinaryPrimitives.ReadInt16BigEndian(data);
    }

    public void Dispose() => client.Disconnect();
}

public sealed class FrameReader
{
    private readonly Stream stream;

    public FrameReader(Stream stream) => this.stream = stream;

    public async Task<byte[]> Next(CancellationToken token)
    {
        var head = new byte[2];
        await stream.ReadExactlyAsync(head, token).ConfigureAwait(false);
        int length = BinaryPrimitives.ReadUInt16BigEndian(head);
        if (length is < 1 or > 260)
        {
            throw new InvalidDataException("length of the frame");
        }
        var body = new byte[length];
        await stream.ReadExactlyAsync(body, token).ConfigureAwait(false);
        return body;
    }
}

public sealed class CycleClock
{
    private readonly Stopwatch watch = Stopwatch.StartNew();

    public bool TooLate(TimeSpan allowed)
    {
        bool late = watch.Elapsed > allowed;
        watch.Restart();
        return late;
    }
}
