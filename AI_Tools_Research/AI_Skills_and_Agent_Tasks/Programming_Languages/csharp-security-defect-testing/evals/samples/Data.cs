using System;
using System.Collections.Generic;
using System.DirectoryServices;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using MongoDB.Bson;

namespace Plant.Samples;

// Planted defects: databases and other places where text becomes a command.
public class Row
{
    public int Id { get; set; }
    public string Name { get; set; } = "";
    public Row? Parent { get; set; }
}

public class PlantContext : DbContext
{
    public DbSet<Row> Rows { get; set; } = null!;
}

public class Data
{
    private readonly PlantContext db = new();
    private const string Connection = "Server=hist01;Database=plant;User Id=sa;Password=Tank4711!;Encrypt=False"; // EXPECT CS-SEC-01 CS-SQL-11 CS-SQL-12

    private static string Text(TcpClient c)
    {
        return new StreamReader(c.GetStream()).ReadLine() ?? "";
    }

    public void Join(SqlConnection sql, TcpClient c)
    {
        using var cmd = new SqlCommand("SELECT level FROM tanks WHERE name = '" + Text(c) + "'", sql); // EXPECT CS-SQL-01
        cmd.ExecuteNonQuery();
    }

    public List<Row> Raw(TcpClient c)
    {
        string name = Text(c);
        return db.Rows.FromSqlRaw($"SELECT * FROM Rows WHERE Name = '{name}'").ToList(); // EXPECT CS-SQL-02
    }

    public void Low(SqlConnection sql, string area)
    {
        using var cmd = new SqlCommand("SELECT level FROM tanks WHERE area = '" + area + "'", sql); // EXPECT CS-SQL-03
        cmd.ExecuteNonQuery();
    }

    public void Sort(SqlConnection sql, TcpClient c)
    {
        using var cmd = new SqlCommand("SELECT level FROM tanks ORDER BY " + Text(c), sql); // EXPECT CS-SQL-04
        cmd.ExecuteNonQuery();
    }

    public object Mongo(TcpClient c)
    {
        return BsonDocument.Parse("{ name: '" + Text(c) + "' }");              // EXPECT CS-SQL-06
    }

    public void Change(SqlConnection sql, double setpoint)
    {
        using var cmd = new SqlCommand("UPDATE limits SET setpoint = @v WHERE tag = 'T1'", sql);
        cmd.Parameters.AddWithValue("@v", setpoint);
        cmd.ExecuteNonQuery();                                                 // EXPECT CS-SQL-07
    }

    public List<string> Each(List<int> ids)
    {
        var names = new List<string>();
        foreach (int id in ids)
        {
            names.Add(db.Rows.First(r => r.Id == id).Name);                    // EXPECT CS-SQL-08
        }
        return names;
    }

    public IQueryable<Row> Late()
    {
        using var context = new PlantContext();
        return context.Rows.Where(r => r.Id > 10);                             // EXPECT CS-SQL-09 CS-LNQ-02
    }

    public int Level(SqlCommand cmd)
    {
        return (int)cmd.ExecuteScalar();                                       // EXPECT CS-SQL-10
    }

    public void Rename(List<int> ids)
    {
        foreach (int id in ids)
        {
            db.Rows.Remove(new Row { Id = id });
            db.SaveChanges();                                                  // EXPECT CS-SQL-13
        }
    }

    public SearchResultCollection Ldap(TcpClient c)
    {
        using var search = new DirectorySearcher("(uid=" + Text(c) + ")");     // EXPECT CS-INJ-01
        return search.FindAll();
    }

    public SqlConnection Connect(TcpClient c)
    {
        return new SqlConnection("Server=hist01;Database=" + Text(c));         // EXPECT CS-INJ-04
    }

    public string ExportCsv(List<Row> rows)
    {
        return string.Join("\n", rows.Select(r => $"{r.Name};{r.Id}"));        // EXPECT CS-INJ-05
    }

    public string Page(TcpClient c)
    {
        return Razor.Parse(Text(c));                                           // EXPECT CS-INJ-06
    }

    public object Compute(System.Data.DataTable table, TcpClient c)
    {
        return table.Compute(Text(c), "");                                     // EXPECT CS-INJ-07
    }
}

[ApiController]
[Route("orders")]
public class OrdersController : ControllerBase
{
    private readonly PlantContext _context;
    private readonly ILogger<OrdersController> _logger;

    public OrdersController(PlantContext context, ILogger<OrdersController> logger)
    {
        _context = context;
        _logger = logger;
    }

    [HttpGet("{id}")]
    public async Task<IActionResult> Get(int id)
    {
        var order = await _context.Rows.FindAsync(id);                         // EXPECT CS-SQL-05
        return order == null ? NotFound() : Ok(order);
    }

    [HttpGet("find")]
    public IActionResult Find(string name)
    {
        _logger.LogInformation("search " + name);                              // EXPECT CS-INJ-03 CS-LOG-06
        Response.Headers["X-Name"] = name;                                     // EXPECT CS-INJ-02
        return Ok();
    }
}
