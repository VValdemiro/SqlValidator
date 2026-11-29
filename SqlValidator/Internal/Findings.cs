using Microsoft.SqlServer.TransactSql.ScriptDom;

namespace SqlValidation.Internal;

internal static class Severity
{
    public const string Critical = "CRITICAL";
    public const string High = "HIGH";
    public const string Medium = "MEDIUM";
    public const string Info = "INFO";

    public static int Weight(string severity) => severity switch
    {
        Critical => 40,
        High => 25,
        Medium => 10,
        Info => 2,
        _ => 0,
    };

    public static bool IsBlocking(string severity) => severity is Critical or High;
}

internal static class RuleCodes
{
    // Input / parsing
    public const string PayloadLimit = "SYS-001";
    public const string ComplexityLimit = "SYS-002";
    public const string InternalError = "SYS-003";
    public const string SyntaxError = "SYN-001";
    public const string NoStatements = "SYN-002";

    // Security
    public const string NotReadOnly = "SEC-001";
    public const string MultipleStatements = "SEC-002";
    public const string Tautology = "SEC-003";
    public const string DangerousCall = "SEC-004";
    public const string TimeDelay = "SEC-005";
    public const string TableNotAllowed = "SEC-006";
    public const string SystemObject = "SEC-007";
    public const string InlineComment = "SEC-008";

    // DML safety
    public const string DmlNotAllowed = "SEC-010";
    public const string MissingWhere = "SEC-011";
    public const string TautologicalWhere = "SEC-012";
    public const string Truncate = "SEC-013";
    public const string Drop = "SEC-014";
    public const string Ddl = "SEC-015";

    // Performance
    public const string SelectStar = "PERF-001";
    public const string Unbounded = "PERF-002";
    public const string LeadingWildcard = "PERF-003";
    public const string DirtyRead = "PERF-004";
    public const string NonSargable = "PERF-005";
}

/// <summary>Collects findings, de-duplicating by rule + position.</summary>
internal sealed class FindingCollector
{
    private readonly List<SqlFinding> _items = [];
    private readonly HashSet<(string Rule, int Line, int Column)> _keys = [];

    public int Count => _items.Count;

    public void Add(string rule, string severity, string message, TSqlFragment? at) =>
        Add(rule, severity, message, at?.StartLine ?? 0, at?.StartColumn ?? 0);

    public void Add(string rule, string severity, string message, int line, int column)
    {
        if (_keys.Add((rule, line, column)))
        {
            _items.Add(SqlParsing.Finding(rule, severity, message, line, column));
        }
    }

    public List<SqlFinding> ToSortedList() =>
        _items.OrderBy(f => f.Line).ThenBy(f => f.Column).ThenBy(f => f.RuleCode, StringComparer.Ordinal).ToList();
}
