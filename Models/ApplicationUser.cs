namespace InsuranceVuln.Models;

public class ApplicationUser
{
    public int Id { get; set; }
    public string Username { get; set; } = string.Empty;

    // VULN (CWE-256): password stored in plaintext, no hashing anywhere in the model
    public string Password { get; set; } = string.Empty;

    public string Role { get; set; } = "User"; // "Admin" or "User"
    public string Email { get; set; } = string.Empty;
}
