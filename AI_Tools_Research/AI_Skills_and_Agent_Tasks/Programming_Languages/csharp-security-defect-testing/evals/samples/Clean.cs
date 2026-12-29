using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Plant.Samples;

// Nothing in this file may be reported. Every part does right what another sample does wrong.
public sealed record Reading(string Tag, double Value, DateTimeOffset Time);

public sealed class ReadingStore
{
    private readonly Func<SqlConnection> connect;

    public ReadingStore(Func<SqlConnection> connect) => this.connect = connect;

    public async Task<List<Reading>> Find(string tag, CancellationToken token)
    {
        var found = new List<Reading>();
        await using var connection = connect();
        await connection.OpenAsync(token).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT Tag, Value, Time FROM Readings WHERE Tag = @tag";
        command.Parameters.AddWithValue("@tag", tag);
        await using DbDataReader reader = await command.ExecuteReaderAsync(token).ConfigureAwait(false);
        while (await reader.ReadAsync(token).ConfigureAwait(false))
        {
            if (reader.IsDBNull(1))
            {
                continue;
            }
            found.Add(new Reading(reader.GetString(0), reader.GetDouble(1), reader.GetFieldValue<DateTimeOffset>(2)));
        }
        return found;
    }
}

[ApiController]
[Authorize]
[Route("readings")]
public sealed class ReadingController : ControllerBase
{
    private readonly ReadingStore store;
    private readonly ILogger<ReadingController> logger;

    public ReadingController(ReadingStore store, ILogger<ReadingController> logger)
    {
        this.store = store;
        this.logger = logger;
    }

    [HttpGet("{tag}")]
    public async Task<ActionResult<List<Reading>>> Get(string tag, CancellationToken token)
    {
        if (tag.Length > 64)
        {
            return BadRequest();
        }
        try
        {
            return await store.Find(tag, token);
        }
        catch (DbException ex)
        {
            logger.LogError(ex, "readings could not be read");
            return StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
    }
}

public sealed class Poller : BackgroundService
{
    private readonly IHttpClientFactory factory;
    private readonly ILogger<Poller> logger;

    public Poller(IHttpClientFactory factory, ILogger<Poller> logger)
    {
        this.factory = factory;
        this.logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(10));
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
        {
            try
            {
                var client = factory.CreateClient("historian");
                using var answer = await client.GetAsync(new Uri("https://historian.example.com/state"), stoppingToken).ConfigureAwait(false);
                answer.EnsureSuccessStatusCode();
            }
            catch (HttpRequestException ex)
            {
                logger.LogWarning(ex, "historian does not answer");
            }
        }
    }
}

public static class Safe
{
    public static int ParsePercent(string text)
    {
        if (!int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out int value) || value < 0 || value > 100)
        {
            throw new ArgumentOutOfRangeException(nameof(text));
        }
        return value;
    }

    public static string ReadReport(string folder, string name)
    {
        string root = Path.GetFullPath(folder) + Path.DirectorySeparatorChar;
        string full = Path.GetFullPath(Path.Combine(root, name));
        if (!full.StartsWith(root, StringComparison.Ordinal))
        {
            throw new UnauthorizedAccessException();
        }
        return File.ReadAllText(full, Encoding.UTF8);
    }

    public static XmlReader OpenXml(Stream input)
    {
        return XmlReader.Create(input, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
    }

    public static Reading? FromJson(string text)
    {
        return JsonSerializer.Deserialize<Reading>(text);
    }

    public static (byte[] Data, byte[] Nonce, byte[] Tag) Seal(byte[] data, byte[] key)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] tag = new byte[16];
        byte[] secret = new byte[data.Length];
        using var aes = new AesGcm(key, 16);
        aes.Encrypt(nonce, data, secret, tag);
        return (secret, nonce, tag);
    }

    public static bool SameProof(byte[] given, byte[] expected)
    {
        return CryptographicOperations.FixedTimeEquals(given, expected);
    }

    public static double Average(IReadOnlyCollection<double> values)
    {
        double sum = 0;
        foreach (double v in values)
        {
            sum += v;
        }
        return values.Count == 0 ? 0 : sum / values.Count;
    }
}

public sealed class Counter
{
    private readonly object gate = new();
    private readonly Dictionary<string, int> counts = new(StringComparer.Ordinal);

    public int Add(string name)
    {
        lock (gate)
        {
            counts.TryGetValue(name, out int n);
            counts[name] = n + 1;
            return n + 1;
        }
    }
}

public sealed class Point : IEquatable<Point>
{
    public Point(int x, int y)
    {
        X = x;
        Y = y;
    }

    public int X { get; }

    public int Y { get; }

    public bool Equals(Point? other) => other is not null && X == other.X && Y == other.Y;

    public override bool Equals(object? obj) => Equals(obj as Point);

    public override int GetHashCode() => HashCode.Combine(X, Y);
}
