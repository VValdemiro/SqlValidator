using System.Text.Json;

namespace SqlValidation.Tests;

public class FormatAndExtractTests
{
    private readonly SqlValidator _sut = new();

    [Fact]
    public void FormatsSql_AndExtractsSortedUniqueTables()
    {
        const string sql = "select o.Id, c.Name from Sales.Orders o join dbo.Customers c on c.Id=o.CustomerId " +
                           "where o.Id in (select OrderId from Sales.Orders) ; insert into AuditLog(Id) values (1)";

        var r = _sut.FormatAndExtractTables(sql);

        Assert.True(r.IsSuccess, r.ErrorMessage);
        Assert.Equal(["AuditLog", "dbo.Customers", "Sales.Orders"], r.ReferencedTables);
        Assert.Equal(["SELECT", "INSERT"], r.StatementTypes);
        Assert.Contains("SELECT", r.FormattedSql);
        Assert.Contains("FROM", r.FormattedSql);
        Assert.Contains('\n', r.FormattedSql);
        Assert.Equal(string.Empty, r.ErrorMessage);
    }

    [Fact]
    public void CteAndAliasTargets_AreNotReportedAsTables()
    {
        const string sql = "WITH x AS (SELECT Id FROM Orders) UPDATE o SET Total = 0 FROM Orders o JOIN x ON x.Id = o.Id WHERE o.Id = 1";

        var r = _sut.FormatAndExtractTables(sql);

        Assert.Equal(["Orders"], r.ReferencedTables);
    }

    [Fact]
    public void OutSystemsPlaceholders_AreRestoredInFormattedSql()
    {
        var r = _sut.FormatAndExtractTables("SELECT {Orders}.[Id] FROM {Orders} WHERE {Orders}.[Total] > 10");

        Assert.True(r.IsSuccess, r.ErrorMessage);
        Assert.Contains("{Orders}", r.FormattedSql);
        Assert.DoesNotContain("[Orders]", r.FormattedSql);
        Assert.Equal(["Orders"], r.ReferencedTables);
    }

    [Fact]
    public void JsonOutput_IsValidJson()
    {
        var r = _sut.FormatAndExtractTables("SELECT Id FROM dbo.Orders");

        using var doc = JsonDocument.Parse(r.JsonOutput);
        Assert.True(doc.RootElement.GetProperty("isSuccess").GetBoolean());
        Assert.Equal("dbo.Orders", doc.RootElement.GetProperty("referencedTables")[0].GetString());
    }

    [Fact]
    public void SyntaxError_ReturnsFailure()
    {
        var r = _sut.FormatAndExtractTables("SELECT FROM WHERE");

        Assert.False(r.IsSuccess);
        Assert.StartsWith("Syntax error at line 1", r.ErrorMessage);
        Assert.Empty(r.ReferencedTables);
        Assert.Equal(string.Empty, r.FormattedSql);
    }
}
