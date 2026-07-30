using InsuranceVuln.Data;
using Microsoft.AspNetCore.Mvc;

namespace InsuranceVuln.Controllers;

public class HomeController : Controller
{
    private readonly AppDbContext _db;

    public HomeController(AppDbContext db)
    {
        _db = db;
    }

    public IActionResult Index()
    {
        return View();
    }

    /// <summary>
    /// ClaimsBoard — VULN (CWE-79): Stored XSS. Claim.Description is stored
    /// as-is (see SubmitClaim below / ClaimUploadController) and the Razor
    /// view renders it with @Html.Raw(), bypassing ASP.NET's default output
    /// encoding entirely.
    /// </summary>
    public IActionResult ClaimsBoard()
    {
        ViewBag.Claims = _db.Claims.ToList();
        return View();
    }

    [HttpPost]
    public IActionResult SubmitClaim(int policyId, string description)
    {
        // VULN (CWE-79 source): no sanitization/encoding applied before storage
        _db.Claims.Add(new Models.Claim { PolicyId = policyId, Description = description, Status = "Pending" });
        _db.SaveChanges();
        return RedirectToAction("ClaimsBoard");
    }

    public IActionResult Error() => View();
}
