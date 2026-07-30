namespace InsuranceVuln.Models;

public class Policy
{
    public int Id { get; set; }
    public int OwnerUserId { get; set; }
    public string PolicyNumber { get; set; } = string.Empty;
    public string CoverageType { get; set; } = string.Empty;
    public decimal PremiumAmount { get; set; }
}

public class Claim
{
    public int Id { get; set; }
    public int PolicyId { get; set; }
    public string Description { get; set; } = string.Empty; // stored XSS sink target
    public string Status { get; set; } = "Pending";
    public string? EvidenceFilePath { get; set; }
}
