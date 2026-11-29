using Microsoft.SqlServer.TransactSql.ScriptDom;
using SqlValidation.Internal;

namespace SqlValidation.Tests;

/// <summary>
/// Verifies, at AST level, that OutSystems {Entity} placeholders are rewritten to bracketed identifiers
/// and that UPDATE/DELETE without WHERE keep a null WhereClause after parsing.
/// </summary>
public class PlaceholderDmlAstTests
{
    [Theory]
    [InlineData("DELETE FROM {Orders}", "DELETE FROM [Orders]")]
    [InlineData("UPDATE {Orders} SET {Orders}.[Status] = 'X'", "UPDATE [Orders] SET [Orders].[Status] = 'X'")]
    [InlineData("SELECT '{Orders}' FROM {Orders} -- {Orders}", "SELECT '{Orders}' FROM [Orders] -- {Orders}")]
    public void Rewriter_ReplacesPlaceholdersOnlyInCode_PreservingLength(string input, string expected)
    {
        var output = PlaceholderRewriter.ToBrackets(input, out var names);

        Assert.Equal(expected, output);
        Assert.Equal(input.Length, output.Length);
        Assert.Equal(["Orders"], names);
    }

    [Fact]
    public void DeleteFromPlaceholder_ParsesWithNullWhereClause()
    {
        var outcome = SqlParsing.Parse("DELETE FROM {Orders}");

        Assert.True(outcome.Success, outcome.ErrorMessage);
        var delete = Assert.IsType<DeleteStatement>(Assert.Single(outcome.Context!.Statements));
        Assert.Null(delete.DeleteSpecification.WhereClause);
        var target = Assert.IsType<NamedTableReference>(delete.DeleteSpecification.Target);
        Assert.Equal("Orders", target.SchemaObject.BaseIdentifier.Value);
    }

    [Fact]
    public void UpdatePlaceholder_ParsesWithNullWhereClause()
    {
        var outcome = SqlParsing.Parse("UPDATE {Orders} SET {Orders}.[Status] = 'X'");

        Assert.True(outcome.Success, outcome.ErrorMessage);
        var update = Assert.IsType<UpdateStatement>(Assert.Single(outcome.Context!.Statements));
        Assert.Null(update.UpdateSpecification.WhereClause);
        var target = Assert.IsType<NamedTableReference>(update.UpdateSpecification.Target);
        Assert.Equal("Orders", target.SchemaObject.BaseIdentifier.Value);
    }
}
