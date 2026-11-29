namespace SqlValidation.Tests;

public class PerformanceTests
{
    private readonly SqlValidator _sut = new();

    [Fact]
    public void SelectStar_IsPerf001()
    {
        var r = _sut.AnalyzeQueryPerformance("SELECT TOP 10 * FROM Orders");

        var f = r.Get("PERF-001");
        Assert.Equal(1, f.Line);
        Assert.Equal(15, f.Column);
    }

    [Fact]
    public void SelectStarInsideExists_IsIgnored()
    {
        var r = _sut.AnalyzeQueryPerformance("SELECT TOP 10 Id FROM Customers c WHERE EXISTS (SELECT * FROM Orders o WHERE o.CustomerId = c.Id)");

        Assert.False(r.Has("PERF-001"), r.Describe());
    }

    [Theory]
    [InlineData("SELECT Id FROM Orders", true)]
    [InlineData("SELECT TOP 100 Id FROM Orders", false)]
    [InlineData("SELECT Id FROM Orders ORDER BY Id OFFSET 0 ROWS FETCH NEXT 50 ROWS ONLY", false)]
    [InlineData("SELECT COUNT(*) FROM Orders", false)]
    [InlineData("SELECT GETDATE()", false)]
    public void UnboundedSelect_IsPerf002(string sql, bool expected)
    {
        Assert.Equal(expected, _sut.AnalyzeQueryPerformance(sql).Has("PERF-002"));
    }

    [Theory]
    [InlineData("SELECT TOP 10 Id FROM Customers WHERE Name LIKE '%son'", true)]
    [InlineData("SELECT TOP 10 Id FROM Customers WHERE Name LIKE '_ohn'", true)]
    [InlineData("SELECT TOP 10 Id FROM Customers WHERE Name LIKE '%' + @Search + '%'", true)]
    [InlineData("SELECT TOP 10 Id FROM Customers WHERE Name LIKE 'Jo%'", false)]
    public void LeadingWildcardLike_IsPerf003(string sql, bool expected)
    {
        Assert.Equal(expected, _sut.AnalyzeQueryPerformance(sql).Has("PERF-003"));
    }

    [Theory]
    [InlineData("SELECT TOP 10 Id FROM Orders WITH (NOLOCK)")]
    [InlineData("SELECT TOP 10 Id FROM Orders WITH (READUNCOMMITTED)")]
    [InlineData("SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED")]
    public void DirtyReads_ArePerf004(string sql)
    {
        Assert.True(_sut.AnalyzeQueryPerformance(sql).Has("PERF-004"));
    }

    [Theory]
    [InlineData("SELECT TOP 10 Id FROM Orders WHERE YEAR(CreatedAt) = 2026", true)]
    [InlineData("SELECT TOP 10 Id FROM Orders WHERE CAST(CreatedAt AS DATE) = @Day", true)]
    [InlineData("SELECT TOP 10 Id FROM Orders WHERE ISNULL(Status, 'X') = 'OPEN'", true)]
    [InlineData("SELECT TOP 10 Id FROM Orders WHERE CreatedAt >= DATEADD(day, -7, GETDATE())", false)]
    [InlineData("SELECT TOP 10 Id FROM Orders WHERE CreatedAt >= @From AND CreatedAt < @To", false)]
    public void FunctionOnColumnInWhere_IsPerf005(string sql, bool expected)
    {
        var r = _sut.AnalyzeQueryPerformance(sql);

        Assert.Equal(expected, r.Has("PERF-005"));
    }

    [Fact]
    public void OptimizedQuery_HasNoFindings_AndIsSafe()
    {
        var r = _sut.AnalyzeQueryPerformance(
            "SELECT TOP 20 Id, Total FROM dbo.Orders WHERE CustomerId = @CustomerId AND CreatedAt >= @Since ORDER BY CreatedAt DESC");

        Assert.True(r.IsValid);
        Assert.True(r.IsSafe);
        Assert.Empty(r.Findings);
    }

    [Fact]
    public void SyntaxError_StopsBeforePerformanceAnalysis()
    {
        var r = _sut.AnalyzeQueryPerformance("SELECT * FORM Orders WHERE");

        Assert.False(r.IsValid);
        Assert.False(r.IsSafe);
        Assert.False(r.Has("PERF-001"));
        Assert.True(r.Has("SYN-001"));
    }
}
