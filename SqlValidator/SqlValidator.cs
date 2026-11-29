using System.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SqlValidation.Internal;

namespace SqlValidation;

/// <summary>
/// ODC External Logic implementation of <see cref="ISqlValidator"/>.
/// 100% offline: parsing is done locally with Microsoft ScriptDom (TSql160Parser).
/// Logging only records operational metrics — never the SQL text or literal values.
/// </summary>
public partial class SqlValidator : ISqlValidator
{
    private readonly ILogger _logger;

    /// <summary>Parameterless constructor (unit tests / fallback). Delegates to the logger constructor.</summary>
    public SqlValidator() : this(NullLogger.Instance)
    {
    }

    /// <summary>Constructor used by the ODC runtime, which injects the <see cref="ILogger"/>.</summary>
    public SqlValidator(ILogger logger)
    {
        _logger = logger ?? NullLogger.Instance;
    }

    public SqlValidationResult ValidateReadOnlyQuery(string sqlQuery, bool allowMultipleStatements = false) =>
        Analyze(nameof(ValidateReadOnlyQuery), sqlQuery, (ctx, f) => Rules.ReadOnly(ctx, f, allowMultipleStatements));

    public SqlValidationResult InspectSqlSecurity(string sqlQuery, string allowedTablesCsv = "") =>
        Analyze(nameof(InspectSqlSecurity), sqlQuery, (ctx, f) => Rules.Security(ctx, f, allowedTablesCsv));

    public SqlValidationResult ValidateDmlSafety(string sqlQuery, bool allowInsert = true, bool allowUpdate = true, bool allowDelete = true) =>
        Analyze(nameof(ValidateDmlSafety), sqlQuery, (ctx, f) => Rules.DmlSafety(ctx, f, allowInsert, allowUpdate, allowDelete));

    public SqlValidationResult AnalyzeQueryPerformance(string sqlQuery) =>
        Analyze(nameof(AnalyzeQueryPerformance), sqlQuery, Rules.Performance);

    public SqlFormatAndMetadataResult FormatAndExtractTables(string sqlQuery)
    {
        const string action = nameof(FormatAndExtractTables);
        var stopwatch = Stopwatch.StartNew();

        if (!SqlParsing.IsPayloadAcceptable(sqlQuery))
        {
            LogInputRejected(_logger, action, ParseFailureKind.Payload.ToString());
            return ResultFactory.FormatFailure(SqlParsing.PayloadErrorMessage);
        }

        SqlFormatAndMetadataResult result;
        try
        {
            result = StackGuard.Run(() =>
            {
                var outcome = SqlParsing.Parse(sqlQuery);
                if (!outcome.Success)
                {
                    return ResultFactory.FormatFailure(outcome.ErrorMessage);
                }

                var ctx = outcome.Context!;
                return ResultFactory.FormatSuccess(ctx, SqlFormatter.Format(ctx), SqlFormatter.ExtractTables(ctx));
            });
        }
        catch (Exception ex)
        {
            LogActionFailed(_logger, action, ex.GetType().Name);
            return ResultFactory.FormatFailure(ResultFactory.InternalErrorMessage);
        }

        LogFormatCompleted(_logger, action, result.IsSuccess, result.StatementTypes.Count, result.ReferencedTables.Count, stopwatch.ElapsedMilliseconds);
        return result;
    }

    private SqlValidationResult Analyze(string action, string sqlQuery, Action<SqlAnalysisContext, FindingCollector> rules)
    {
        var stopwatch = Stopwatch.StartNew();

        // Payload guard runs before anything else and never throws.
        if (!SqlParsing.IsPayloadAcceptable(sqlQuery))
        {
            LogInputRejected(_logger, action, ParseFailureKind.Payload.ToString());
            var payload = SqlParsing.Parse(sqlQuery);
            return ResultFactory.Failure(payload.ErrorMessage, payload.Findings);
        }

        SqlValidationResult result;
        var failureKind = ParseFailureKind.None;
        try
        {
            result = StackGuard.Run(() =>
            {
                // Mandatory parse first: any ParseError stops the analysis immediately.
                var outcome = SqlParsing.Parse(sqlQuery);
                if (!outcome.Success)
                {
                    failureKind = outcome.FailureKind;
                    return ResultFactory.Failure(outcome.ErrorMessage, outcome.Findings);
                }

                var findings = new FindingCollector();
                rules(outcome.Context!, findings);
                return ResultFactory.Success(outcome.Context!, findings);
            });
        }
        catch (Exception ex)
        {
            LogActionFailed(_logger, action, ex.GetType().Name);
            return ResultFactory.InternalError();
        }

        if (failureKind is ParseFailureKind.Complexity)
        {
            LogInputRejected(_logger, action, failureKind.ToString());
        }

        LogActionCompleted(_logger, action, result.StatementCount, result.Findings.Count,
            failureKind == ParseFailureKind.Syntax, result.IsSafe, result.RiskScore, stopwatch.ElapsedMilliseconds);
        return result;
    }

    [LoggerMessage(EventId = 1000, Level = LogLevel.Information,
        Message = "SQL Validator {Action} completed: statements={StatementCount}, findings={FindingCount}, syntaxError={HasSyntaxError}, safe={IsSafe}, riskScore={RiskScore}, elapsedMs={ElapsedMs}")]
    private static partial void LogActionCompleted(ILogger logger, string action, int statementCount, int findingCount,
        bool hasSyntaxError, bool isSafe, int riskScore, long elapsedMs);

    [LoggerMessage(EventId = 1001, Level = LogLevel.Information,
        Message = "SQL Validator {Action} completed: success={IsSuccess}, statements={StatementCount}, tables={TableCount}, elapsedMs={ElapsedMs}")]
    private static partial void LogFormatCompleted(ILogger logger, string action, bool isSuccess, int statementCount, int tableCount, long elapsedMs);

    [LoggerMessage(EventId = 1002, Level = LogLevel.Warning,
        Message = "SQL Validator {Action} rejected input: {Reason} safety limit")]
    private static partial void LogInputRejected(ILogger logger, string action, string reason);

    [LoggerMessage(EventId = 1003, Level = LogLevel.Error,
        Message = "SQL Validator {Action} failed with {ExceptionType}")]
    private static partial void LogActionFailed(ILogger logger, string action, string exceptionType);
}
