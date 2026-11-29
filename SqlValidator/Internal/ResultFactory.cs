using System.Runtime.ExceptionServices;
using System.Text.Json;
using Microsoft.SqlServer.TransactSql.ScriptDom;

namespace SqlValidation.Internal;

internal static class ResultFactory
{
    public const string InternalErrorMessage = "Internal error while analysing the SQL query.";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false,
    };

    public static SqlValidationResult Success(SqlAnalysisContext ctx, FindingCollector collector)
    {
        var findings = collector.ToSortedList();
        var result = new SqlValidationResult
        {
            IsValid = true,
            IsSafe = !findings.Any(f => Severity.IsBlocking(f.Severity)),
            RiskScore = Math.Min(100, findings.Sum(f => Severity.Weight(f.Severity))),
            StatementCount = ctx.Statements.Count,
            StatementTypes = ctx.Statements.Select(SqlParsing.StatementKind).ToList(),
            Findings = findings,
            ErrorMessage = string.Empty,
        };
        return WithJson(result);
    }

    public static SqlValidationResult Failure(string errorMessage, IReadOnlyList<SqlFinding> findings) =>
        WithJson(new SqlValidationResult
        {
            IsValid = false,
            IsSafe = false,
            RiskScore = 100,
            StatementCount = 0,
            StatementTypes = [],
            Findings = [.. findings],
            ErrorMessage = errorMessage,
        });

    public static SqlValidationResult InternalError() =>
        Failure(InternalErrorMessage, [SqlParsing.Finding(RuleCodes.InternalError, Severity.Critical, InternalErrorMessage, 0, 0)]);

    public static SqlFormatAndMetadataResult FormatSuccess(SqlAnalysisContext ctx, string formattedSql, List<string> tables) =>
        WithJson(new SqlFormatAndMetadataResult
        {
            IsSuccess = true,
            FormattedSql = formattedSql,
            StatementTypes = ctx.Statements.Select(SqlParsing.StatementKind).ToList(),
            ReferencedTables = tables,
            ErrorMessage = string.Empty,
        });

    public static SqlFormatAndMetadataResult FormatFailure(string errorMessage) =>
        WithJson(new SqlFormatAndMetadataResult
        {
            IsSuccess = false,
            FormattedSql = string.Empty,
            StatementTypes = [],
            ReferencedTables = [],
            ErrorMessage = errorMessage,
        });

    private static SqlValidationResult WithJson(SqlValidationResult r)
    {
        r.JsonOutput = JsonSerializer.Serialize(new
        {
            isValid = r.IsValid,
            isSafe = r.IsSafe,
            riskScore = r.RiskScore,
            statementCount = r.StatementCount,
            statementTypes = r.StatementTypes,
            findings = r.Findings.Select(f => new
            {
                ruleCode = f.RuleCode,
                severity = f.Severity,
                message = f.Message,
                line = f.Line,
                column = f.Column,
            }),
            errorMessage = r.ErrorMessage,
        }, JsonOptions);
        return r;
    }

    private static SqlFormatAndMetadataResult WithJson(SqlFormatAndMetadataResult r)
    {
        r.JsonOutput = JsonSerializer.Serialize(new
        {
            isSuccess = r.IsSuccess,
            statementTypes = r.StatementTypes,
            referencedTables = r.ReferencedTables,
            errorMessage = r.ErrorMessage,
        }, JsonOptions);
        return r;
    }
}

internal static class SqlFormatter
{
    public static string Format(SqlAnalysisContext ctx)
    {
        var generator = new Sql160ScriptGenerator(new SqlScriptGeneratorOptions
        {
            KeywordCasing = KeywordCasing.Uppercase,
            IncludeSemicolons = true,
            IndentationSize = 4,
            AlignClauseBodies = true,
            NewLineBeforeFromClause = true,
            NewLineBeforeWhereClause = true,
            NewLineBeforeGroupByClause = true,
            NewLineBeforeOrderByClause = true,
            NewLineBeforeHavingClause = true,
            NewLineBeforeJoinClause = true,
            MultilineSelectElementsList = true,
            MultilineWherePredicatesList = true,
        });
        generator.GenerateScript(ctx.Script, out var formatted);
        return PlaceholderRewriter.RestoreBraces(formatted.Trim(), ctx.PlaceholderNames);
    }

    public static List<string> ExtractTables(SqlAnalysisContext ctx) =>
        TableReferenceVisitor.Collect(ctx.Script)
            .Where(t => t.At is NamedTableReference)
            .Select(t => t.DisplayName)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Order(StringComparer.OrdinalIgnoreCase)
            .ToList();
}

/// <summary>
/// Runs the analysis on a dedicated thread with a large stack. ScriptDom parsers, visitors and the
/// script generator are recursive; deep (but within-limits) ASTs must never crash the ODC container.
/// </summary>
internal static class StackGuard
{
    private const int StackSizeBytes = 256 * 1024 * 1024;

    public static T Run<T>(Func<T> work)
    {
        T result = default!;
        ExceptionDispatchInfo? error = null;
        var thread = new Thread(() =>
        {
            try
            {
                result = work();
            }
            catch (Exception ex)
            {
                error = ExceptionDispatchInfo.Capture(ex);
            }
        }, StackSizeBytes)
        {
            IsBackground = true,
            Name = "SqlValidator.Analysis",
        };
        thread.Start();
        thread.Join();
        error?.Throw();
        return result;
    }
}
