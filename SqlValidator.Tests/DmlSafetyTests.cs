namespace SqlValidation.Tests;

public class DmlSafetyTests
{
    private readonly SqlValidator _sut = new();

    [Fact]
    public void UpdateWithoutWhere_IsCritical()
    {
        var r = _sut.ValidateDmlSafety("UPDATE Orders SET Status = 'CLOSED'");

        Assert.False(r.IsSafe);
        Assert.Equal("CRITICAL", r.Get("SEC-011").Severity);
    }

    [Fact]
    public void DeleteWithoutWhere_IsCritical()
    {
        var r = _sut.ValidateDmlSafety("DELETE FROM Orders");

        Assert.False(r.IsSafe);
        Assert.True(r.Has("SEC-011"));
    }

    [Theory]
    [InlineData("UPDATE Orders SET Status = 'X' WHERE 1 = 1")]
    [InlineData("DELETE FROM Orders WHERE 'a' = 'a'")]
    [InlineData("DELETE FROM Orders WHERE Id = @Id OR 1 = 1")]
    public void TautologicalWhere_IsCritical(string sql)
    {
        var r = _sut.ValidateDmlSafety(sql);

        Assert.False(r.IsSafe);
        Assert.Equal("CRITICAL", r.Get("SEC-012").Severity);
    }

    [Fact]
    public void FilteredDml_IsSafe()
    {
        const string sql = """
            INSERT INTO Orders (CustomerId, Total) VALUES (@CustomerId, @Total);
            UPDATE Orders SET Total = @Total WHERE Id = @Id;
            DELETE o FROM Orders o JOIN Customers c ON c.Id = o.CustomerId WHERE c.Id = @CustomerId;
            """;

        var r = _sut.ValidateDmlSafety(sql);

        Assert.True(r.IsSafe, r.Describe());
        Assert.Equal(["INSERT", "UPDATE", "DELETE"], r.StatementTypes);
    }

    [Fact]
    public void Truncate_IsAlwaysBlocked()
    {
        var r = _sut.ValidateDmlSafety("TRUNCATE TABLE Orders", allowInsert: true, allowUpdate: true, allowDelete: true);

        Assert.False(r.IsSafe);
        Assert.True(r.Has("SEC-013"));
    }

    [Fact]
    public void Drop_IsAlwaysBlocked()
    {
        var r = _sut.ValidateDmlSafety("DROP TABLE Orders");

        Assert.False(r.IsSafe);
        Assert.True(r.Has("SEC-014"));
    }

    [Theory]
    [InlineData("INSERT INTO Orders (Id) VALUES (1)", false, true, true)]
    [InlineData("UPDATE Orders SET Total = 1 WHERE Id = 1", true, false, true)]
    [InlineData("DELETE FROM Orders WHERE Id = 1", true, true, false)]
    public void DisallowedDmlKind_IsBlocked(string sql, bool allowInsert, bool allowUpdate, bool allowDelete)
    {
        var r = _sut.ValidateDmlSafety(sql, allowInsert, allowUpdate, allowDelete);

        Assert.False(r.IsSafe);
        Assert.True(r.Has("SEC-010"), r.Describe());
    }

    [Fact]
    public void DeleteWithoutWhere_OnOutSystemsEntity_IsCritical()
    {
        var r = _sut.ValidateDmlSafety("DELETE FROM {Orders}");

        Assert.True(r.IsValid, r.Describe());
        Assert.False(r.IsSafe);
        Assert.Equal("CRITICAL", r.Get("SEC-011").Severity);
    }

    [Fact]
    public void UpdateWithoutWhere_OnOutSystemsEntity_IsCritical()
    {
        var r = _sut.ValidateDmlSafety("UPDATE {Orders} SET {Orders}.[Status] = 'X'");

        Assert.True(r.IsValid, r.Describe());
        Assert.False(r.IsSafe);
        Assert.Equal("CRITICAL", r.Get("SEC-011").Severity);
    }

    [Theory]
    [InlineData("DELETE {Orders}")]
    [InlineData("DELETE FROM {Orders} WHERE 1 = 1")]
    [InlineData("UPDATE {Orders} SET [Status] = 'X' WHERE {Orders}.[Id] = @Id OR 'a' = 'a'")]
    [InlineData("DELETE {Orders} FROM {Orders} INNER JOIN {Customers} ON {Customers}.[Id] = {Orders}.[CustomerId]")]
    public void UnfilteredDml_OnOutSystemsEntities_IsCritical(string sql)
    {
        var r = _sut.ValidateDmlSafety(sql);

        Assert.True(r.IsValid, r.Describe());
        Assert.False(r.IsSafe, r.Describe());
        Assert.Contains(r.Findings, f => f.RuleCode is "SEC-011" or "SEC-012" && f.Severity == "CRITICAL");
    }

    [Fact]
    public void FilteredDml_OnOutSystemsEntity_IsSafe()
    {
        var r = _sut.ValidateDmlSafety("UPDATE {Orders} SET {Orders}.[Status] = 'X' WHERE {Orders}.[Id] = @Id");

        Assert.True(r.IsSafe, r.Describe());
    }

    [Fact]
    public void DeleteNestedInsideIfBlock_IsStillDetected()
    {
        var r = _sut.ValidateDmlSafety("IF @Purge = 1 BEGIN DELETE FROM Orders END");

        Assert.False(r.IsSafe);
        Assert.True(r.Has("SEC-011"));
    }
}
