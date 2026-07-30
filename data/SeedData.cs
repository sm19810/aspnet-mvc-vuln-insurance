using InsuranceVuln.Models;

namespace InsuranceVuln.Data;

public static class SeedData
{
    // VULN (CWE-798): hardcoded seed credentials
    public const string AdminUser = "admin";
    public const string AdminPass = "admin123";
    public const string RegularUser = "pholder";
    public const string RegularPass = "Password1";

    public static void Seed(AppDbContext db)
    {
        if (db.Users.Any()) return;

        // VULN (CWE-256): plaintext password storage
        var admin = new ApplicationUser { Username = AdminUser, Password = AdminPass, Role = "Admin", Email = "admin@insurancevuln.example" };
        var user = new ApplicationUser { Username = RegularUser, Password = RegularPass, Role = "User", Email = "pholder@insurancevuln.example" };
        db.Users.AddRange(admin, user);
        db.SaveChanges();

        var policy = new Policy { OwnerUserId = user.Id, PolicyNumber = "POL-1001", CoverageType = "Auto", PremiumAmount = 820.50m };
        db.Policies.Add(policy);
        db.SaveChanges();

        db.Claims.Add(new Claim { PolicyId = policy.Id, Description = "Rear bumper collision", Status = "Pending" });
        db.SaveChanges();
    }
}
