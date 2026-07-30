#pragma warning disable SYSLIB0011 // BinaryFormatter is obsolete/removed upstream; kept here intentionally for benchmark realism
using System.Runtime.Serialization.Formatters.Binary;
using System.Xml;
using Microsoft.AspNetCore.Mvc;

namespace InsuranceVuln.Controllers;

[ApiController]
[Route("api/state")]
public class StateBackupController : ControllerBase
{
    /// <summary>
    /// RestoreSession — VULN (CWE-502): Insecure/Unsafe Deserialization.
    /// BinaryFormatter deserializes a client-supplied byte blob with no type
    /// filtering or allow-list, a well-known .NET remote-code-execution
    /// gadget-chain vector (the legacy sibling to the "ViewState" MAC/
    /// encryption issues seen in classic ASP.NET / Web Forms).
    /// </summary>
    [HttpPost("restore-session")]
    public IActionResult RestoreSession()
    {
        using var ms = new MemoryStream();
        Request.Body.CopyToAsync(ms).Wait();
        ms.Position = 0;

        var formatter = new BinaryFormatter(); // VULN sink
        var obj = formatter.Deserialize(ms);

        return Ok(new { status = "restored", type = obj?.GetType().FullName });
    }

    /// <summary>
    /// ImportPolicyXml — VULN (CWE-611): XXE. XmlDocument is configured with
    /// an XmlUrlResolver and DTD processing left enabled, so a crafted
    /// DOCTYPE/ENTITY declaration can read local files or trigger SSRF.
    /// </summary>
    [HttpPost("import-policy-xml")]
    public IActionResult ImportPolicyXml([FromBody] string xml)
    {
        var doc = new XmlDocument
        {
            XmlResolver = new XmlUrlResolver() // VULN: reintroduces external entity resolution
        };
        doc.LoadXml(xml); // VULN sink
        return Ok(new { status = "imported", root = doc.DocumentElement?.Name });
    }
}
