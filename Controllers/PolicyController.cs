using InsuranceVuln.Data;
using Microsoft.AspNetCore.Mvc;

namespace InsuranceVuln.Controllers;

[ApiController]
[Route("api/policies")]
public class PolicyController : ControllerBase
{
    private readonly AppDbContext _db;

    public PolicyController(AppDbContext db)
    {
        _db = db;
    }

    /// <summary>
    /// GetPolicy — VULN (CWE-639): IDOR. Any authenticated caller can fetch
    /// any other user's policy by guessing the numeric id; no check that the
    /// caller owns this policy or holds an Admin role.
    /// </summary>
    [HttpGet("{id}")]
    public IActionResult GetPolicy(int id)
    {
        var policy = _db.Policies.Find(id);
        if (policy is null) return NotFound();
        return Ok(policy);
    }

    /// <summary>
    /// Redirect — VULN (CWE-601): Open Redirect. The redirect target is taken
    /// directly from a query parameter with no allow-list/validation.
    /// </summary>
    [HttpGet("redirect")]
    public IActionResult RedirectToPartner([FromQuery] string url)
    {
        return Redirect(url); // VULN sink
    }
}
