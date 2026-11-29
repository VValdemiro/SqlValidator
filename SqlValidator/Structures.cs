using OutSystems.ExternalLibraries.SDK;

namespace SqlValidation;

/// <summary>A single rule violation detected in the analysed SQL.</summary>
[OSStructure(Description = "A single rule violation detected in the analysed SQL.")]
public struct SqlFinding
{
    [OSStructureField(Description = "Rule identifier, e.g. SEC-001 or PERF-002.", Length = 20)]
    public string RuleCode;

    [OSStructureField(Description = "CRITICAL, HIGH, MEDIUM or INFO.", Length = 10)]
    public string Severity;

    [OSStructureField(Description = "Human-readable description of the finding. Never contains SQL literal values.", Length = 2000)]
    public string Message;

    [OSStructureField(Description = "1-based line where the offending fragment starts (0 when not applicable).")]
    public int Line;

    [OSStructureField(Description = "1-based column where the offending fragment starts (0 when not applicable).")]
    public int Column;
}

/// <summary>Result of the validation / inspection / performance actions.</summary>
[OSStructure(Description = "Result of a SQL validation, security inspection, DML safety or performance analysis.")]
public struct SqlValidationResult
{
    [OSStructureField(Description = "True when the SQL is syntactically valid T-SQL (parsed without errors).")]
    public bool IsValid;

    [OSStructureField(Description = "True when no CRITICAL or HIGH finding was raised.")]
    public bool IsSafe;

    [OSStructureField(Description = "Aggregated risk score from 0 (no risk) to 100 (maximum risk).")]
    public int RiskScore;

    [OSStructureField(Description = "Number of statements found in the script.")]
    public int StatementCount;

    [OSStructureField(Description = "Statement kinds in script order, e.g. SELECT, UPDATE, DROP TABLE.")]
    public List<string> StatementTypes;

    [OSStructureField(Description = "Rule violations found, ordered by position.")]
    public List<SqlFinding> Findings;

    [OSStructureField(Description = "Syntax / payload error description. Empty on success.", Length = 2000)]
    public string ErrorMessage;

    [OSStructureField(Description = "The same result serialised as JSON (useful for logging or AI agents).", Length = 100000)]
    public string JsonOutput;
}

/// <summary>Result of <c>FormatAndExtractTables</c>.</summary>
[OSStructure(Description = "Formatted SQL plus metadata (statement kinds and referenced tables).")]
public struct SqlFormatAndMetadataResult
{
    [OSStructureField(Description = "True when the SQL was parsed and formatted successfully.")]
    public bool IsSuccess;

    [OSStructureField(Description = "Formatted and indented SQL generated from the AST (comments are not preserved).", Length = 100000)]
    public string FormattedSql;

    [OSStructureField(Description = "Statement kinds in script order, e.g. SELECT, INSERT.")]
    public List<string> StatementTypes;

    [OSStructureField(Description = "Unique, alphabetically sorted list of referenced tables/views (schema-qualified when present).")]
    public List<string> ReferencedTables;

    [OSStructureField(Description = "Syntax / payload error description. Empty on success.", Length = 2000)]
    public string ErrorMessage;

    [OSStructureField(Description = "The same result serialised as JSON.", Length = 100000)]
    public string JsonOutput;
}
