using InsuranceVuln.Data;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace InsuranceVuln.Tests;

public class RawClaimRepositoryTests : IDisposable
{
    private readonly SqliteConnection _keepAliveConnection;
    private readonly RawClaimRepository _repo;
    private const string ConnStr = "Data Source=:memory:?cache=shared";

    public RawClaimRepositoryTests()
    {
        // Keep an in-memory SQLite connection alive for the duration of the test
        _keepAliveConnection = new SqliteConnection(ConnStr);
        _keepAliveConnection.Open();

        using (var cmd = _keepAliveConnection.CreateCommand())
        {
            cmd.CommandText = "CREATE TABLE Users (Id INTEGER PRIMARY KEY AUTOINCREMENT, Username TEXT, Password TEXT, Role TEXT)";
            cmd.ExecuteNonQuery();
        }
        using (var cmd = _keepAliveConnection.CreateCommand())
        {
            cmd.CommandText = "INSERT INTO Users (Username, Password, Role) VALUES ('pholder', 'Password1', 'User')";
            cmd.ExecuteNonQuery();
        }

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:Default"] = ConnStr
            })
            .Build();

        _repo = new RawClaimRepository(config);
    }

    [Fact]
    public void LoginRaw_ValidCredentials_ReturnsRow()
    {
        var row = _repo.LoginRaw("pholder", "Password1");
        Assert.NotNull(row);
        Assert.Equal("pholder", row!["Username"]);
    }

    /// <summary>
    /// Documents the injection surface: a boolean-based bypass succeeds
    /// against the intentionally vulnerable concatenated query, without
    /// knowing the real password.
    /// </summary>
    [Fact]
    public void LoginRaw_SqlInjectionBypass_Succeeds()
    {
        var row = _repo.LoginRaw("pholder' -- ", "irrelevant");
        Assert.NotNull(row);
    }

    public void Dispose()
    {
        _keepAliveConnection.Dispose();
    }
}
