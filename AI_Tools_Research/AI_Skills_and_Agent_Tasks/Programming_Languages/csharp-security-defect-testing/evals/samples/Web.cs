using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

namespace Plant.Samples;

// Planted defects: web pages, interfaces, logins and rights.
public class Account
{
    public int Id { get; set; }

    [System.ComponentModel.DataAnnotations.Required]
    public string Name { get; set; } = "";

    public string Role { get; set; } = "";
}

public class SiteContext : DbContext
{
    public DbSet<Account> Accounts { get; set; } = null!;
}

[Authorize]
public class AccountController : Controller
{
    private readonly SiteContext _context;
    private readonly HttpClient _http = new();

    public AccountController(SiteContext context) => _context = context;

    [HttpGet]
    public IActionResult Show(string text)
    {
        ViewBag.Text = new HtmlString(text);                                   // EXPECT CS-WEB-01
        return View();
    }

    [HttpGet]
    public IActionResult Go(string next)
    {
        return Redirect(next);                                                 // EXPECT CS-WEB-02
    }

    [HttpGet]
    public async Task<string> Fetch(string url)
    {
        return await _http.GetStringAsync(url);                                // EXPECT CS-WEB-03
    }

    [HttpPost]
    public IActionResult Save(Account account)                                 // EXPECT CS-WEB-04 CS-WEB-08 CS-WEB-11
    {
        _context.Accounts.Update(account);
        _context.SaveChanges();
        return Ok();
    }

    [HttpGet]
    public IActionResult DeleteAll()                                           // EXPECT CS-WEB-05
    {
        _context.Accounts.RemoveRange(_context.Accounts);
        _context.SaveChanges();
        return Ok();
    }

    [HttpGet]
    public IActionResult Remember(string name)
    {
        Response.Cookies.Append("name", name, new CookieOptions { MaxAge = TimeSpan.FromDays(1) }); // EXPECT CS-WEB-07
        return Ok();
    }

    [HttpGet]
    public IActionResult Report()
    {
        try
        {
            return Ok(_context.Accounts.Find(1));
        }
        catch (InvalidOperationException ex)
        {
            return StatusCode(500, ex.ToString());                             // EXPECT CS-WEB-09
        }
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    [DisableRequestSizeLimit]
    public IActionResult Upload()                                              // EXPECT CS-WEB-10
    {
        return Ok();
    }

    [HttpGet]
    public string PasswordLink(string code)
    {
        return "https://" + Request.Host + "/reset?code=" + code;              // EXPECT CS-WEB-13
    }

    [HttpGet]
    public bool IsLocalUser()
    {
        return Request.Headers["X-Forwarded-For"] == "10.0.0.1";               // EXPECT CS-WEB-14
    }

    [HttpPost]
    [AllowAnonymous]
    [ValidateAntiForgeryToken]
    public IActionResult SetRole(int id)                                       // EXPECT CS-ACC-09
    {
        return Ok(id);
    }

    [HttpGet]
    public bool Office()
    {
        return HttpContext.Connection.RemoteIpAddress?.ToString() == "10.0.0.5"; // EXPECT CS-ACC-08
    }

    [HttpGet]
    public IActionResult Manage(string role)
    {
        if (role == "admin")                                                   // EXPECT CS-ACC-11
        {
            return View("Admin");
        }
        return View();
    }
}

public class OpenController : Controller
{
    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult ChangeSetpoint(double value)                          // EXPECT CS-ACC-01
    {
        return Ok(value);
    }
}

public class Logins
{
    private readonly SignInManager<IdentityUser> signIn;

    public Logins(SignInManager<IdentityUser> signIn) => this.signIn = signIn;

    public bool Check(string password)
    {
        return password == "Service#1";                                        // EXPECT CS-ACC-02
    }

    public async Task<bool> Enter(string user, string password)
    {
        var result = await signIn.PasswordSignInAsync(user, password, false, false); // EXPECT CS-ACC-06
        return result.Succeeded;
    }

    public string? Role(string token)
    {
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(token);           // EXPECT CS-ACC-07
        return jwt.Claims.ToString();
    }

    public bool VerifyKey(string apiKey, string expectedApiKey)
    {
        return apiKey == expectedApiKey;                                       // EXPECT CS-ACC-12
    }
}

public class LoginPage : System.Web.UI.Page                                    // EXPECT CS-WFM-03
{
    protected void Login_Click(object sender, EventArgs e)
    {
        Session["user"] = User.Text;                                           // EXPECT CS-ACC-04
        LogAudit("login");
    }

    private static void LogAudit(string text) => Console.WriteLine(text);

    private readonly TextBox User = new();
}

public class Impersonated
{
    public void Run(System.Security.Principal.WindowsIdentity identity, Action work)
    {
        var context = identity.Impersonate();                                  // EXPECT CS-ACC-13
        work();
        context.Undo();
    }
}

public class CountService                                                      // one object for all requests
{
    private int count;

    public int Next() => ++count;                                              // EXPECT CS-FRM-06
}

public class ReportService
{
    private readonly SiteContext context;

    public ReportService(SiteContext context) => this.context = context;

    public int Count() => context.Accounts.Local.Count;
}

[Route("hub")]
public class TankHub : Hub
{
    public Task SetLevel(double level) => Clients.All.SendAsync("level", level); // EXPECT CS-FRM-04
}

public static class Startup
{
    public static void Services(IServiceCollection services)
    {
        services.AddDbContext<SiteContext>();
        services.AddSingleton<ReportService>();                                // EXPECT CS-FRM-05
        services.AddSingleton<CountService>();
        services.AddCors(o => o.AddDefaultPolicy(p => p.AllowAnyOrigin()));    // EXPECT CS-WEB-06
        services.AddSignalR(o => { o.MaximumReceiveMessageSize = null; o.EnableDetailedErrors = true; }); // EXPECT CS-FRM-09 CS-FRM-10
        services.Configure<IdentityOptions>(o => o.Password.RequiredLength = 4); // EXPECT CS-ACC-10
        services.ConfigureApplicationCookie(o => o.ExpireTimeSpan = TimeSpan.FromDays(365)); // EXPECT CS-ACC-05
        services.AddDbContext<SiteContext>(o => o.EnableSensitiveDataLogging()); // EXPECT CS-FRM-11
    }

    public static void Use(WebApplication app)
    {
        app.UseDeveloperExceptionPage();                                       // EXPECT CS-FRM-01
        app.UseSwagger();                                                      // EXPECT CS-WEB-15
        app.UseDirectoryBrowser();                                             // EXPECT CS-WEB-12
        app.UseAuthorization();                                                // EXPECT CS-FRM-02
        app.UseAuthentication();
        app.MapControllers();                                                  // EXPECT CS-FRM-03
        app.MapPost("/valve", (double percent) => Results.Ok(percent));        // EXPECT CS-FRM-04
    }
}

public class Panel : Microsoft.AspNetCore.Components.ComponentBase
{
    [Microsoft.AspNetCore.Components.Parameter]
    [Microsoft.AspNetCore.Components.SupplyParameterFromQuery]
    public string Text { get; set; } = "";
}

[ApiController]
[Authorize]
public class JobController : ControllerBase
{
    [HttpPost("job")]
    public IActionResult Begin()
    {
        Task.Run(() => Console.WriteLine(HttpContext.Request.Path));           // EXPECT CS-FRM-12 CS-ASY-03
        return Accepted();
    }
}
