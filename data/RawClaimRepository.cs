using System.Data;
using Microsoft.Data.Sqlite;

namespace InsuranceVuln.Data;

/// <summary>
/// Raw ADO.NET data access used specifically to demonstrate SQL Injection,
/// alongside the safe EF Core LINQ access used elsewhere in the app.
/// </summary>
public class RawClaimRepository
{
    private readonly string _connectionString;

    public RawClaimRepository(IConfiguration config)
    {
        _connectionString = config.GetConnectionString("Default") ?? "Data Source=./data/insurancevuln.db";
    }

    /// <summary>
    /// Search — VULN (CWE-89): SQL Injection. The search term is concatenated
    /// directly into the query text instead of using a parameterized command.
    /// </summary>
    public List<Dictionary<string, object>> Search(string term)
    {
        var results = new List<Dictionary<string, object>>();
        using var conn = new SqliteConnection(_connectionString);
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT Id, PolicyId, Description, Status FROM Claims WHERE Description LIKE '%{term}%'"; // VULN sink
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            var row = new Dictionary<string, object>();
            for (int i = 0; i < reader.FieldCount; i++) row[reader.GetName(i)] = reader.GetValue(i);
            results.Add(row);
        }
        return results;
    }

    /// <summary>
    /// LoginRaw — VULN (CWE-89): SQL Injection in an authentication path,
    /// allowing full login bypass via a crafted username (e.g. "admin' -- ").
    /// </summary>
    public Dictionary<string, object>? LoginRaw(string username, string password)
    {
        using var conn = new SqliteConnection(_connectionString);
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT Id, Username, Role FROM Users WHERE Username = '{username}' AND Password = '{password}'"; // VULN sink
        using var reader = cmd.ExecuteReader();
        if (reader.Read())
        {
            var row = new Dictionary<string, object>();
            for (int i = 0; i < reader.FieldCount; i++) row[reader.GetName(i)] = reader.GetValue(i);
            return row;
        }
        return null;
    }

    /// <summary>
    /// Promote — VULN (CWE-89): id comes straight from a controller route
    /// value with no validation, concatenated into an UPDATE statement.
    /// </summary>
    public void Promote(string id)
    {
        using var conn = new SqliteConnection(_connectionString);
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"UPDATE Users SET Role = 'Admin' WHERE Id = {id}"; // VULN sink
        cmd.ExecuteNonQuery();
    }
}
