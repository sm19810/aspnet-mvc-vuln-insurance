using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;

namespace InsuranceVuln.Controllers;

[ApiController]
[Route("api/reports")]
public class ReportController : ControllerBase
{
    /// <summary>
    /// HashDocument — VULN (CWE-327/CWE-328): MD5/SHA1 used for document
    /// integrity hashing; both are cryptographically broken for this purpose.
    /// </summary>
    [HttpGet("hash")]
    public IActionResult HashDocument([FromQuery] string input, [FromQuery] string algo = "MD5")
    {
        byte[] hash;
        if (algo.Equals("SHA1", StringComparison.OrdinalIgnoreCase))
        {
            using var sha1 = SHA1.Create(); // VULN
            hash = sha1.ComputeHash(Encoding.UTF8.GetBytes(input));
        }
        else
        {
            using var md5 = MD5.Create(); // VULN
            hash = md5.ComputeHash(Encoding.UTF8.GetBytes(input));
        }
        return Ok(new { hash = Convert.ToHexString(hash) });
    }

    /// <summary>
    /// EncryptLegacy — VULN (CWE-327): DES with ECB mode, plus a hardcoded
    /// key — both individually and jointly severe cryptographic failures.
    /// ECB mode leaks plaintext block patterns; DES has a trivially small
    /// 56-bit effective key space.
    /// </summary>
    [HttpGet("encrypt-legacy")]
    public IActionResult EncryptLegacy([FromQuery] string input)
    {
        using var des = DES.Create();
        des.Mode = CipherMode.ECB; // VULN: ECB mode
        des.Key = Encoding.UTF8.GetBytes("8charKey"); // VULN (CWE-798): hardcoded 8-byte DES key
        des.Padding = PaddingMode.PKCS7;

        using var encryptor = des.CreateEncryptor();
        var plainBytes = Encoding.UTF8.GetBytes(input);
        var cipherBytes = encryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);

        return Ok(new { cipher = Convert.ToBase64String(cipherBytes) });
    }

    /// <summary>
    /// GenerateClaimToken — VULN (CWE-338): System.Random used to generate a
    /// "unique" claim-reference token; predictable, not cryptographically
    /// secure (should use RandomNumberGenerator / System.Security.Cryptography).
    /// </summary>
    [HttpGet("claim-token")]
    public IActionResult GenerateClaimToken()
    {
        var random = new Random(); // VULN: insecure RNG
        return Ok(new { token = random.Next(100000, 999999).ToString() });
    }
}
