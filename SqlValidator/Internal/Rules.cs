using Microsoft.SqlServer.TransactSql.ScriptDom;

namespace SqlValidation.Internal;

/// <summary>Rule sets for each Server Action. All rules operate on an already-parsed AST.</summary>
internal static class Rules
{
    // ---------------------------------------------------------------- 1. ValidateReadOnlyQuery
    public static void ReadOnly(SqlAnalysisContext ctx, FindingCollector findings, bool allowMultipleStatements)
    {
        CheckMultipleStatements(ctx, findings, allowMultipleStatements);

        foreach (var statement in ctx.Statements)
        {
            if (statement is SelectStatement select)
            {
                if (select.Into is not null)
                {
                    findings.Add(RuleCodes.NotReadOnly, Severity.Critical,
                        "SELECT ... INTO creates a new table and is not a read-only operation.", select);
                }

                continue;
            }

            findings.Add(RuleCodes.NotReadOnly, Severity.Critical,
                $"{SqlParsing.StatementKind(statement)} statement is not allowed in a read-only query; only SELECT (including WITH ... SELECT) is permitted.",
                statement);
        }

        // Defence in depth: a SELECT can still reach OPENROWSET / xp_* / WAITFOR.
        DangerousCallDetector.Detect(ctx, findings);
    }

    // ---------------------------------------------------------------- 2. InspectSqlSecurity
    public static void Security(SqlAnalysisContext ctx, FindingCollector findings, string? allowedTablesCsv)
    {
        CheckMultipleStatements(ctx, findings, allowMultiple: false);

        var tautologies = new TautologyVisitor();
        ctx.Script.Accept(tautologies);
        foreach (var hit in tautologies.Hits)
        {
            if (hit.Kind == TautologyKind.OrBranch)
            {
                findings.Add(RuleCodes.Tautology, Severity.Critical,
                    "Tautological OR condition (always TRUE, e.g. OR 1=1) detected in WHERE clause; classic SQL injection pattern.", hit.At);
            }
            else
            {
                findings.Add(RuleCodes.Tautology, Severity.High,
                    "WHERE condition is always TRUE (e.g. WHERE 1=1) and filters no rows.", hit.At);
            }
        }

        DangerousCallDetector.Detect(ctx, findings);

        var allowlist = TableAllowlist.Parse(allowedTablesCsv);
        foreach (var table in TableReferenceVisitor.Collect(ctx.Script))
        {
            if (table.IsSystemObject)
            {
                findings.Add(RuleCodes.SystemObject, Severity.Critical,
                    $"Access to system/platform object '{table.DisplayName}' is not allowed (sys.*, INFORMATION_SCHEMA.*, ossys_*, system databases).",
                    table.At);
            }
            else if (!allowlist.IsEmpty && !allowlist.Allows(table))
            {
                findings.Add(RuleCodes.TableNotAllowed, Severity.High,
                    $"Table '{table.DisplayName}' is not in the allowed tables list.", table.At);
            }
        }

        foreach (var token in ctx.Tokens)
        {
            if (token.TokenType is TSqlTokenType.SingleLineComment or TSqlTokenType.MultilineComment)
            {
                findings.Add(RuleCodes.InlineComment, Severity.Medium,
                    "SQL comment detected; comments are often used to truncate the remainder of an injected query.",
                    token.Line, token.Column);
            }
        }
    }

    // ---------------------------------------------------------------- 3. ValidateDmlSafety
    public static void DmlSafety(SqlAnalysisContext ctx, FindingCollector findings, bool allowInsert, bool allowUpdate, bool allowDelete)
    {
        // Walk every statement, including those nested in IF / BEGIN...END / TRY...CATCH blocks.
        foreach (var statement in StatementCollector.All(ctx.Script))
        {
            switch (statement)
            {
                case InsertStatement insert when !allowInsert:
                    findings.Add(RuleCodes.DmlNotAllowed, Severity.Critical, "INSERT statements are not allowed.", insert);
                    break;

                case UpdateStatement update:
                    if (!allowUpdate)
                    {
                        findings.Add(RuleCodes.DmlNotAllowed, Severity.Critical, "UPDATE statements are not allowed.", update);
                    }

                    CheckWhere(update.UpdateSpecification?.WhereClause, "UPDATE", update, findings);
                    break;

                case DeleteStatement delete:
                    if (!allowDelete)
                    {
                        findings.Add(RuleCodes.DmlNotAllowed, Severity.Critical, "DELETE statements are not allowed.", delete);
                    }

                    CheckWhere(delete.DeleteSpecification?.WhereClause, "DELETE", delete, findings);
                    break;

                case MergeStatement merge:
                    CheckMerge(merge, findings, allowInsert, allowUpdate, allowDelete);
                    break;

                case TruncateTableStatement truncate:
                    findings.Add(RuleCodes.Truncate, Severity.Critical,
                        "TRUNCATE TABLE removes every row without row-level logging or WHERE filtering and is always blocked.", truncate);
                    break;

                default:
                    var typeName = statement.GetType().Name;
                    if (typeName.StartsWith("Drop", StringComparison.Ordinal))
                    {
                        findings.Add(RuleCodes.Drop, Severity.Critical,
                            $"{SqlParsing.StatementKind(statement)} is destructive and is always blocked.", statement);
                    }
                    else if (typeName.StartsWith("Create", StringComparison.Ordinal) || typeName.StartsWith("Alter", StringComparison.Ordinal))
                    {
                        findings.Add(RuleCodes.Ddl, Severity.High,
                            $"{SqlParsing.StatementKind(statement)} is a schema change (DDL) and is not expected in a DML flow.", statement);
                    }

                    break;
            }
        }
    }

    private static void CheckWhere(WhereClause? where, string verb, TSqlFragment statement, FindingCollector findings)
    {
        if (where is null || (where.SearchCondition is null && where.Cursor is null))
        {
            findings.Add(RuleCodes.MissingWhere, Severity.Critical,
                $"{verb} without a WHERE clause affects every row of the table.", statement);
        }
        else if (TautologyVisitor.IsAlwaysTrue(where.SearchCondition))
        {
            findings.Add(RuleCodes.TautologicalWhere, Severity.Critical,
                $"{verb} with an always-TRUE WHERE clause (e.g. WHERE 1=1) affects every row of the table.", where);
        }
    }

    private static void CheckMerge(MergeStatement merge, FindingCollector findings, bool allowInsert, bool allowUpdate, bool allowDelete)
    {
        foreach (var clause in merge.MergeSpecification?.ActionClauses ?? [])
        {
            var (allowed, verb) = clause.Action switch
            {
                InsertMergeAction => (allowInsert, "INSERT"),
                UpdateMergeAction => (allowUpdate, "UPDATE"),
                DeleteMergeAction => (allowDelete, "DELETE"),
                _ => (true, string.Empty),
            };

            if (!allowed)
            {
                findings.Add(RuleCodes.DmlNotAllowed, Severity.Critical, $"MERGE contains a {verb} action, which is not allowed.", clause);
            }
        }
    }

    // ---------------------------------------------------------------- 4. AnalyzeQueryPerformance
    public static void Performance(SqlAnalysisContext ctx, FindingCollector findings) =>
        ctx.Script.Accept(new PerformanceVisitor(findings));

    // ---------------------------------------------------------------- shared
    private static void CheckMultipleStatements(SqlAnalysisContext ctx, FindingCollector findings, bool allowMultiple)
    {
        if (!allowMultiple && ctx.Statements.Count > 1)
        {
            findings.Add(RuleCodes.MultipleStatements, Severity.Critical,
                $"{ctx.Statements.Count} statements found; stacked/multiple statements are not allowed (e.g. '; DROP ...' injection).",
                ctx.Statements[1]);
        }
    }

    private sealed class StatementCollector : TSqlFragmentVisitor
    {
        private readonly List<TSqlStatement> _statements = [];

        public static List<TSqlStatement> All(TSqlFragment root)
        {
            var collector = new StatementCollector();
            root.Accept(collector);
            return collector._statements;
        }

        public override void Visit(TSqlStatement node) => _statements.Add(node);
    }
}
