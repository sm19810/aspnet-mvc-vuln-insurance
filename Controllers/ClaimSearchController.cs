using InsuranceVuln.Data;
using Microsoft.AspNetCore.Mvc;

namespace InsuranceVuln.Controllers;

[ApiController]
[Route("api/claims")]
public class ClaimSearchController : ControllerBase
{
    private readonly RawClaimRepository _repo;
    private static readonly HttpClient _http = new();

    public ClaimSearchController(RawClaimRepository repo)
    {
        _repo = repo;
    }

    [HttpGet("search")]
    public IActionResult Search([FromQuery] string q, [FromQuery] string? format)
    {
        var results = _repo.Search(q); // VULN: CWE-89, see RawClaimRepository

        if (format == "html")
        {
            // VULN (CWE-79): Reflected XSS — the raw search term is
            // interpolated directly into an HTML response with no encoding.
            var body = $"<h1>Results for: {q}</h1><ul>";
            foreach (var row in results)
                body += $"<li>{row["Description"]}: {row["Status"]}</li>";
            body += "</ul>";
            return Content(body, "text/html");
        }

        return Ok(results);
    }

    /// <summary>
    /// FetchPartnerDoc — VULN (CWE-918): Server-Side Request Forgery. The
    /// "url" parameter is passed straight to HttpClient with no allow-list,
    /// enabling requests to internal services or cloud metadata endpoints.
    /// </summary>
    [HttpGet("partner-doc-proxy")]
    public async Task<IActionResult> FetchPartnerDoc([FromQuery] string url)
    {
        var bytes = await _http.GetByteArrayAsync(url); // VULN sink
        return File(bytes, "application/octet-stream");
    }
}
