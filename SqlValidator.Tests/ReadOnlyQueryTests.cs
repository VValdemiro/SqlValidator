namespace SqlValidation.Tests;

public class ReadOnlyQueryTests
{
    private readonly SqlValidator _sut = new();

    [Fact]
    public void SimpleSelect_IsValidAndSafe()
    {
        var r = _sut.ValidateReadOnlyQuery("SELECT TOP 10 Id, Name FROM dbo.Customers WHERE Id = @Id");

        Assert.True(r.IsValid, r.Describe());
        Assert.True(r.IsSafe, r.Describe());
        Assert.Equal(0, r.RiskScore);
        Assert.Equal(1, r.StatementCount);
        Assert.Equal(["SELECT"], r.StatementTypes);
        Assert.Empty(r.Findings);
        Assert.Equal(string.Empty, r.ErrorMessage);
    }

    [Fact]
    public void CteSelect_IsSafe()
    {
        const string sql = """
            WITH RecentOrders AS (
                SELECT CustomerId, COUNT(*) AS Total FROM Orders WHERE CreatedAt >= @Since GROUP BY CustomerId
            )
            SELECT c.Name, r.Total FROM Customers c JOIN RecentOrders r ON r.CustomerId = c.Id
            """;

        var r = _sut.ValidateReadOnlyQuery(sql);

        Assert.True(r.IsValid, r.Describe());
        Assert.True(r.IsSafe, r.Describe());
        Assert.Equal(["SELECT"], r.StatementTypes);
    }

    [Theory]
    [InlineData("INSERT INTO Orders (Id) VALUES (1)", "INSERT")]
    [InlineData("UPDATE Orders SET Total = 0 WHERE Id = 1", "UPDATE")]
    [InlineData("DELETE FROM Orders WHERE Id = 1", "DELETE")]
    [InlineData("DROP TABLE Orders", "DROP TABLE")]
    [InlineData("TRUNCATE TABLE Orders", "TRUNCATE TABLE")]
    [InlineData("ALTER TABLE Orders ADD Notes NVARCHAR(100)", "ALTER TABLE ADD TABLE ELEMENT")]
    [InlineData("CREATE TABLE Evil (Id INT)", "CREATE TABLE")]
    [InlineData("EXEC dbo.DoSomething", "EXECUTE")]
    [InlineData("MERGE INTO Orders AS t USING Staging AS s ON t.Id = s.Id WHEN MATCHED THEN UPDATE SET t.Total = s.Total;", "MERGE")]
    [InlineData("GRANT SELECT ON Orders TO PUBLIC", "GRANT")]
    public void NonSelectStatements_AreBlockedAsCritical(string sql, string expectedKind)
    {
        var r = _sut.ValidateReadOnlyQuery(sql);

        Assert.True(r.IsValid, r.Describe());
        Assert.False(r.IsSafe);
        var finding = r.Get("SEC-001");
        Assert.Equal("CRITICAL", finding.Severity);
        Assert.Equal(expectedKind, r.StatementTypes[0]);
    }

    [Fact]
    public void MultipleSelects_AreBlockedByDefault_AndAllowedWithFlag()
    {
        const string sql = "SELECT TOP 1 Id FROM Orders; SELECT TOP 1 Id FROM Customers;";

        var blocked = _sut.ValidateReadOnlyQuery(sql);
        var allowed = _sut.ValidateReadOnlyQuery(sql, allowMultipleStatements: true);

        Assert.False(blocked.IsSafe);
        Assert.Equal("CRITICAL", blocked.Get("SEC-002").Severity);
        Assert.Equal(2, blocked.StatementCount);
        Assert.True(allowed.IsSafe, allowed.Describe());
    }

    [Fact]
    public void SelectInto_IsNotReadOnly()
    {
        var r = _sut.ValidateReadOnlyQuery("SELECT * INTO BackupOrders FROM Orders");

        Assert.False(r.IsSafe);
        Assert.True(r.Has("SEC-001"));
    }

    [Fact]
    public void SelectFromOpenRowset_IsBlockedEvenThoughItIsASelect()
    {
        var r = _sut.ValidateReadOnlyQuery("SELECT TOP 1 a.* FROM OPENROWSET('SQLNCLI', 'Server=x;Trusted_Connection=yes;', 'SELECT 1') AS a");

        Assert.False(r.IsSafe);
        Assert.True(r.Has("SEC-004"), r.Describe());
    }

    [Fact]
    public void OutSystemsEntityPlaceholders_AreSupported()
    {
        var r = _sut.ValidateReadOnlyQuery("SELECT TOP 50 {Orders}.[Id] FROM {Orders} WHERE {Orders}.[CustomerId] = @CustomerId");

        Assert.True(r.IsValid, r.Describe());
        Assert.True(r.IsSafe, r.Describe());
    }
}
