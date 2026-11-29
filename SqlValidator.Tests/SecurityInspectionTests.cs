namespace SqlValidation.Tests;

public class SecurityInspectionTests
{
    private readonly SqlValidator _sut = new();

    [Fact]
    public void CleanParameterizedQuery_IsSafe()
    {
        var r = _sut.InspectSqlSecurity("SELECT TOP 10 Id FROM Orders WHERE CustomerId = @CustomerId AND Status = 'OPEN'");

        Assert.True(r.IsSafe, r.Describe());
        Assert.Empty(r.Findings);
    }

    [Fact]
    public void StackedDropStatement_IsCritical()
    {
        var r = _sut.InspectSqlSecurity("SELECT * FROM Users WHERE Name = 'x'; DROP TABLE Users; --'");

        Assert.False(r.IsSafe);
        var stacked = r.Get("SEC-002");
        Assert.Equal("CRITICAL", stacked.Severity);
        Assert.Equal(1, stacked.Line);
        Assert.True(r.Has("SEC-008"), "Trailing comment should be reported.");
        Assert.Equal(["SELECT", "DROP TABLE"], r.StatementTypes);
    }

    [Theory]
    [InlineData("SELECT * FROM Users WHERE Name = '' OR 1 = 1")]
    [InlineData("SELECT * FROM Users WHERE Name = '' OR 'a' = 'a'")]
    [InlineData("SELECT * FROM Users WHERE Id = 5 OR 1 = 2 OR 1 = 1")]
    [InlineData("SELECT * FROM Users WHERE Id = @Id OR Name = Name")]
    [InlineData("SELECT * FROM Users WHERE Active = 1 AND (Id = @Id OR 2 > 1)")]
    public void TautologicalOrInjection_IsCritical(string sql)
    {
        var r = _sut.InspectSqlSecurity(sql);

        Assert.False(r.IsSafe);
        Assert.Equal("CRITICAL", r.Get("SEC-003").Severity);
    }

    [Fact]
    public void DynamicBuilderIdiom_WhereOneEqualsOneAndFilter_IsNotATautology()
    {
        var r = _sut.InspectSqlSecurity("SELECT TOP 5 Id FROM Orders WHERE 1 = 1 AND CustomerId = @CustomerId");

        Assert.False(r.Has("SEC-003"), r.Describe());
        Assert.True(r.IsSafe);
    }

    [Theory]
    [InlineData("EXEC xp_cmdshell 'dir c:\\'", "SEC-004")]
    [InlineData("EXEC sp_executesql @sql", "SEC-004")]
    [InlineData("EXEC('SELECT 1')", "SEC-004")]
    [InlineData("SELECT * FROM OPENROWSET('SQLNCLI', 'Server=evil;', 'SELECT 1') AS x", "SEC-004")]
    [InlineData("SELECT * FROM OPENDATASOURCE('SQLNCLI', 'Data Source=evil;').db.dbo.T", "SEC-004")]
    [InlineData("SELECT 1; WAITFOR DELAY '00:00:10'", "SEC-005")]
    public void DangerousProceduresAndFunctions_AreCritical(string sql, string rule)
    {
        var r = _sut.InspectSqlSecurity(sql);

        Assert.True(r.IsValid, r.Describe());
        Assert.False(r.IsSafe);
        Assert.Equal("CRITICAL", r.Get(rule).Severity);
    }

    [Fact]
    public void DangerousNameInsideStringLiteral_IsNotReported()
    {
        var r = _sut.InspectSqlSecurity("SELECT TOP 1 Id FROM AuditLog WHERE Message = 'xp_cmdshell was blocked'");

        Assert.False(r.Has("SEC-004"), r.Describe());
        Assert.True(r.IsSafe);
    }

    [Fact]
    public void Allowlist_AllowsListedTables_AndBlocksOthers()
    {
        const string sql = "SELECT TOP 10 o.Id FROM Orders o JOIN dbo.Customers c ON c.Id = o.CustomerId JOIN Payments p ON p.OrderId = o.Id";

        var r = _sut.InspectSqlSecurity(sql, "Orders, Customers");

        Assert.False(r.IsSafe);
        var finding = Assert.Single(r.Findings, f => f.RuleCode == "SEC-006");
        Assert.Contains("Payments", finding.Message);
        Assert.Equal("HIGH", finding.Severity);
    }

    [Fact]
    public void Allowlist_IgnoresCteNamesAndAliases()
    {
        const string sql = "WITH Top5 AS (SELECT TOP 5 Id FROM Orders) SELECT t.Id FROM Top5 t";

        var r = _sut.InspectSqlSecurity(sql, "Orders");

        Assert.True(r.IsSafe, r.Describe());
    }

    [Theory]
    [InlineData("SELECT name FROM sys.objects")]
    [InlineData("SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES")]
    [InlineData("SELECT Username FROM ossys_User")]
    [InlineData("SELECT Id FROM Orders UNION SELECT id FROM sysobjects")]
    public void SystemTables_AreBlocked(string sql)
    {
        var r = _sut.InspectSqlSecurity(sql, "Orders");

        Assert.False(r.IsSafe);
        Assert.Equal("CRITICAL", r.Get("SEC-007").Severity);
    }

    [Fact]
    public void RiskScore_IsCappedAt100()
    {
        var r = _sut.InspectSqlSecurity("SELECT * FROM sys.objects WHERE 1=1 OR 2=2; EXEC xp_cmdshell 'x'; WAITFOR DELAY '0:0:5'");

        Assert.Equal(100, r.RiskScore);
    }
}
