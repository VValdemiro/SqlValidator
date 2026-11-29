using Microsoft.SqlServer.TransactSql.ScriptDom;
using SqlValidation.Internal;

namespace SqlValidation.Tests;

public class TautologyVisitorTests
{
    private static BooleanExpression ParseWhere(string condition)
    {
        var parser = new TSql160Parser(true);
        var script = (TSqlScript)parser.Parse(new StringReader($"SELECT 1 FROM T WHERE {condition}"), out var errors);
        Assert.Empty(errors);
        var select = (SelectStatement)script.Batches[0].Statements[0];
        return ((QuerySpecification)select.QueryExpression).WhereClause.SearchCondition;
    }

    [Theory]
    [InlineData("1 = 1", true)]
    [InlineData("'a' = 'a'", true)]
    [InlineData("'A' = 'a  '", true)]
    [InlineData("1 = 2", false)]
    [InlineData("1 = 2 OR 1 = 1", true)]
    [InlineData("1 <> 1", false)]
    [InlineData("2 > 1", true)]
    [InlineData("'1' = 1", true)]
    [InlineData("1 + 1 = 2", true)]
    [InlineData("-1 < 0", true)]
    [InlineData("1 IN (3, 2, 1)", true)]
    [InlineData("5 BETWEEN 1 AND 10", true)]
    [InlineData("NOT (1 = 2)", true)]
    [InlineData("Name = Name", true)]
    [InlineData("NULL IS NULL", true)]
    [InlineData("NULL = NULL", null)]
    [InlineData("Id = @Id", null)]
    [InlineData("1 = 1 AND Id = @Id", null)]
    [InlineData("1 = 2 AND Id = @Id", false)]
    public void Evaluate_UsesThreeValuedLogic(string condition, bool? expected)
    {
        Assert.Equal(expected, TautologyVisitor.Evaluate(ParseWhere(condition)));
    }

    [Fact]
    public void Visitor_ReportsOrBranch_InsideSubquery()
    {
        var parser = new TSql160Parser(true);
        var script = parser.Parse(new StringReader(
            "SELECT Id FROM Orders WHERE CustomerId IN (SELECT Id FROM Customers WHERE Name = @n OR 1 = 1)"), out _);
        var visitor = new TautologyVisitor();

        script.Accept(visitor);

        var hit = Assert.Single(visitor.Hits);
        Assert.Equal(TautologyKind.OrBranch, hit.Kind);
    }
}
