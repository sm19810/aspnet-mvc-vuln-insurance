using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using InsuranceVuln.Data;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;

namespace InsuranceVuln.Controllers;

[ApiController]
[Route("api/auth")]
public class AuthController : ControllerBase
{
    private readonly ILogger<AuthController> _logger;
    private readonly RawClaimRepository _repo;

    // VULN (CWE-798): hardcoded JWT signing secret
    private const string JwtSecret = "SuperSecretJWT";

    // VULN (CWE-798): hardcoded backdoor admin account, checked before the DB
    private const string BackdoorUser = "admin";
    private const string BackdoorPass = "admin123";

    public AuthController(ILogger<AuthController> logger, RawClaimRepository repo)
    {
        _logger = logger;
        _repo = repo;
    }

    public record LoginRequest(string Username, string Password);

    [HttpPost("login")]
    public IActionResult Login([FromBody] LoginRequest req)
    {
        // VULN (CWE-532): logging raw credentials
        _logger.LogInformation("Login attempt username={Username} password={Password}", req.Username, req.Password);

        string role;
        if (req.Username == BackdoorUser && req.Password == BackdoorPass)
        {
            role = "Admin"; // VULN: hardcoded backdoor bypasses the database entirely
        }
        else
        {
            var row = _repo.LoginRaw(req.Username, req.Password); // VULN: SQLi, see RawClaimRepository
            if (row is null) return Unauthorized(new { error = "invalid credentials" });
            role = row["Role"]?.ToString() ?? "User";
        }

        var claims = new[]
        {
            new Claim(ClaimTypes.Name, req.Username),
            new Claim(ClaimTypes.Role, role),
        };

        // VULN (CWE-347 amplifier): no explicit algorithm allow-list configured
        // downstream when this token is validated (see StateBackupController),
        // and the same hardcoded key is reused inline here (CWE-798).
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(JwtSecret));
        var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
        var token = new JwtSecurityToken(
            claims: claims,
            expires: DateTime.UtcNow.AddHours(24), // VULN: 24h lifetime, no rotation/refresh
            signingCredentials: creds);

        var tokenStr = new JwtSecurityTokenHandler().WriteToken(token);

        // VULN (CWE-532): logging issued JWT
        _logger.LogInformation("Issued token for {Username}: {Token}", req.Username, tokenStr);

        // VULN (CWE-614/CWE-1004): cookie set without Secure/HttpOnly/SameSite
        Response.Cookies.Append("session", tokenStr, new CookieOptions { HttpOnly = false, Secure = false });

        return Ok(new { token = tokenStr, role });
    }

    public record RegisterRequest(string Username, string Password, string Email);

    [HttpPost("register")]
    public IActionResult Register([FromBody] RegisterRequest req)
    {
        // VULN (CWE-521): no password policy enforcement whatsoever
        _logger.LogInformation("Registering user {Username} with password {Password}", req.Username, req.Password); // VULN (CWE-532)
        return Created("", new { status = "registered", username = req.Username });
    }
}
