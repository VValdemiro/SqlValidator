using OutSystems.ExternalLibraries.SDK;

namespace SqlValidation;

/// <summary>
/// ODC External Library entry point. Every public method is exposed as a Server Action.
/// Public signatures only use string, int, bool, List&lt;string&gt; and the three [OSStructure] types.
/// </summary>
[OSInterface(Name = "SqlValidator", Description = "AST-based SQL security, injection prevention, DML safety, and performance analyzer for OutSystems ODC.", IconResourceName = "SqlValidator.resources.icon.png")]
public interface ISqlValidator
{
    [OSAction(Description = "Validates that the SQL contains only read-only SELECT statements (CTEs included). Any DML, DDL, EXEC, MERGE, GRANT, SELECT INTO or (by default) multiple statements are blocked as CRITICAL.", ReturnName = "Result")]
    SqlValidationResult ValidateReadOnlyQuery(
        [OSParameter(Description = "The T-SQL to validate. Max 4.5 MB (UTF-8).")] string sqlQuery,
        [OSParameter(Description = "When False (default), more than one statement is blocked.")] bool allowMultipleStatements = false);

    [OSAction(Description = "Inspects SQL for injection patterns: stacked statements, tautologies (1=1, 'a'='a'), dangerous procedures/functions (xp_cmdshell, sp_executesql, OPENROWSET, OPENDATASOURCE, WAITFOR DELAY), system catalog access and, optionally, tables outside an allowlist.", ReturnName = "Result")]
    SqlValidationResult InspectSqlSecurity(
        [OSParameter(Description = "The T-SQL to inspect. Max 4.5 MB (UTF-8).")] string sqlQuery,
        [OSParameter(Description = "Optional comma-separated table allowlist, e.g. \"Orders,dbo.Customers\". Empty disables the allowlist check.")] string allowedTablesCsv = "");

    [OSAction(Description = "Checks data-modification safety: blocks UPDATE/DELETE without WHERE or with a tautological WHERE, TRUNCATE, DROP and any DML kind that is not allowed.", ReturnName = "Result")]
    SqlValidationResult ValidateDmlSafety(
        [OSParameter(Description = "The T-SQL to check. Max 4.5 MB (UTF-8).")] string sqlQuery,
        [OSParameter(Description = "Allow INSERT statements.")] bool allowInsert = true,
        [OSParameter(Description = "Allow UPDATE statements (always require a non-tautological WHERE).")] bool allowUpdate = true,
        [OSParameter(Description = "Allow DELETE statements (always require a non-tautological WHERE).")] bool allowDelete = true);

    [OSAction(Description = "Audits performance anti-patterns: SELECT * (PERF-001), unbounded SELECT (PERF-002), leading-wildcard LIKE (PERF-003), NOLOCK/READUNCOMMITTED (PERF-004) and functions over columns in WHERE (PERF-005).", ReturnName = "Result")]
    SqlValidationResult AnalyzeQueryPerformance(
        [OSParameter(Description = "The T-SQL to analyse. Max 4.5 MB (UTF-8).")] string sqlQuery);

    [OSAction(Description = "Formats/indents the SQL from its AST and extracts the sorted, unique list of referenced tables and the statement kinds.", ReturnName = "Result")]
    SqlFormatAndMetadataResult FormatAndExtractTables(
        [OSParameter(Description = "The T-SQL to format. Max 4.5 MB (UTF-8).")] string sqlQuery);
}
