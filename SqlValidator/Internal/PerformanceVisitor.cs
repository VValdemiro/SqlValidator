using Microsoft.SqlServer.TransactSql.ScriptDom;

namespace SqlValidation.Internal;

/// <summary>Detects performance anti-patterns PERF-001..PERF-005 on the AST.</summary>
internal sealed class PerformanceVisitor(FindingCollector findings) : TSqlFragmentVisitor
{
    private static readonly HashSet<string> AggregateFunctions = new(StringComparer.OrdinalIgnoreCase)
    {
        "COUNT", "COUNT_BIG", "SUM", "AVG", "MIN", "MAX", "STRING_AGG", "STDEV", "STDEVP", "VAR", "VARP",
        "CHECKSUM_AGG", "APPROX_COUNT_DISTINCT", "GROUPING", "GROUPING_ID",
    };

    private int _existsDepth;

    // PERF-001 — SELECT * (ignored inside EXISTS (SELECT * ...), where it is harmless).
    public override void ExplicitVisit(ExistsPredicate node)
    {
        _existsDepth++;
        base.ExplicitVisit(node);
        _existsDepth--;
    }

    public override void Visit(SelectStarExpression node)
    {
        if (_existsDepth == 0)
        {
            findings.Add(RuleCodes.SelectStar, Severity.Medium,
                "SELECT * retrieves every column; list only the columns you need to reduce I/O and network payload.", node);
        }
    }

    // PERF-002 — SELECT without TOP / OFFSET ... FETCH.
    public override void Visit(SelectStatement node)
    {
        if (node.Into is null && IsUnbounded(node.QueryExpression))
        {
            findings.Add(RuleCodes.Unbounded, Severity.Medium,
                "SELECT without TOP or OFFSET ... FETCH may return an unbounded result set; add a row limit or pagination.", node);
        }
    }

    // PERF-003 — LIKE '%...' / LIKE '_...'.
    public override void Visit(LikePredicate node)
    {
        var prefix = LeadingLiteral(node.SecondExpression);
        if (prefix is { Length: > 0 } && (prefix[0] == '%' || prefix[0] == '_'))
        {
            findings.Add(RuleCodes.LeadingWildcard, Severity.Medium,
                "LIKE pattern starts with a wildcard (% or _), which prevents index seeks and forces a scan.", node);
        }
    }

    // PERF-004 — NOLOCK / READUNCOMMITTED.
    public override void Visit(TableHint node)
    {
        if (node.HintKind is TableHintKind.NoLock or TableHintKind.ReadUncommitted)
        {
            findings.Add(RuleCodes.DirtyRead, Severity.Medium,
                $"Table hint {node.HintKind.ToString().ToUpperInvariant()} allows dirty/duplicate/missing reads; prefer READ COMMITTED SNAPSHOT.", node);
        }
    }

    public override void Visit(SetTransactionIsolationLevelStatement node)
    {
        if (node.Level == IsolationLevel.ReadUncommitted)
        {
            findings.Add(RuleCodes.DirtyRead, Severity.Medium,
                "READ UNCOMMITTED isolation allows dirty/duplicate/missing reads; prefer READ COMMITTED SNAPSHOT.", node);
        }
    }

    // PERF-005 — functions applied to columns inside WHERE (non-SARGable predicates).
    public override void Visit(WhereClause node)
    {
        if (node.SearchCondition is null)
        {
            return;
        }

        var finder = new NonSargableFinder();
        node.SearchCondition.Accept(finder);
        foreach (var (call, name) in finder.Hits)
        {
            findings.Add(RuleCodes.NonSargable, Severity.Medium,
                $"Function {name} is applied to a column in WHERE, which makes the predicate non-SARGable (index seek impossible). Rewrite as a range on the raw column.", call);
        }
    }

    private static bool IsUnbounded(QueryExpression? query)
    {
        if (query is null || query.OffsetClause?.FetchExpression is not null)
        {
            return false;
        }

        return query switch
        {
            QueryParenthesisExpression p => IsUnbounded(p.QueryExpression),
            BinaryQueryExpression b => IsUnbounded(b.FirstQueryExpression) || IsUnbounded(b.SecondQueryExpression),
            QuerySpecification q => q.FromClause is not null && q.TopRowFilter is null && !IsSingleRowAggregate(q),
            _ => false,
        };
    }

    /// <summary>SELECT COUNT(*) FROM T (no GROUP BY) always returns a single row.</summary>
    private static bool IsSingleRowAggregate(QuerySpecification q) =>
        q.GroupByClause is null &&
        q.SelectElements.Count > 0 &&
        q.SelectElements.All(e => e is SelectScalarExpression { Expression: FunctionCall f } &&
                                  AggregateFunctions.Contains(f.FunctionName.Value) && f.OverClause is null);

    private static string? LeadingLiteral(ScalarExpression? expression) => expression switch
    {
        StringLiteral s => s.Value,
        ParenthesisExpression p => LeadingLiteral(p.Expression),
        BinaryExpression { BinaryExpressionType: BinaryExpressionType.Add } b => LeadingLiteral(b.FirstExpression),
        _ => null,
    };

    /// <summary>Finds function calls over columns inside one search condition (subqueries are skipped: they have their own WHERE).</summary>
    private sealed class NonSargableFinder : TSqlFragmentVisitor
    {
        private static readonly HashSet<string> DatePartFunctions = new(StringComparer.OrdinalIgnoreCase)
        {
            "DATEADD", "DATEDIFF", "DATEDIFF_BIG", "DATEPART", "DATENAME", "DATETRUNC", "DATE_BUCKET",
        };

        public List<(TSqlFragment Call, string Name)> Hits { get; } = [];

        public override void ExplicitVisit(ScalarSubquery node)
        {
        }

        public override void ExplicitVisit(QuerySpecification node)
        {
        }

        public override void ExplicitVisit(FunctionCall node)
        {
            var skipFirst = DatePartFunctions.Contains(node.FunctionName.Value);
            var args = node.Parameters.Skip(skipFirst ? 1 : 0);
            if (args.Any(ColumnFinder.Contains))
            {
                Hits.Add((node, node.FunctionName.Value.ToUpperInvariant()));
                return;
            }

            base.ExplicitVisit(node);
        }

        public override void ExplicitVisit(CastCall node) => Report(node, "CAST", node.Parameter, () => base.ExplicitVisit(node));

        public override void ExplicitVisit(TryCastCall node) => Report(node, "TRY_CAST", node.Parameter, () => base.ExplicitVisit(node));

        public override void ExplicitVisit(ConvertCall node) => Report(node, "CONVERT", node.Parameter, () => base.ExplicitVisit(node));

        public override void ExplicitVisit(TryConvertCall node) => Report(node, "TRY_CONVERT", node.Parameter, () => base.ExplicitVisit(node));

        public override void ExplicitVisit(LeftFunctionCall node) => ReportMany(node, "LEFT", node.Parameters, () => base.ExplicitVisit(node));

        public override void ExplicitVisit(RightFunctionCall node) => ReportMany(node, "RIGHT", node.Parameters, () => base.ExplicitVisit(node));

        public override void ExplicitVisit(CoalesceExpression node) => ReportMany(node, "COALESCE", node.Expressions, () => base.ExplicitVisit(node));

        private void Report(TSqlFragment node, string name, ScalarExpression argument, Action descend)
        {
            if (ColumnFinder.Contains(argument))
            {
                Hits.Add((node, name));
            }
            else
            {
                descend();
            }
        }

        private void ReportMany(TSqlFragment node, string name, IEnumerable<ScalarExpression> arguments, Action descend)
        {
            if (arguments.Any(ColumnFinder.Contains))
            {
                Hits.Add((node, name));
            }
            else
            {
                descend();
            }
        }
    }

    private sealed class ColumnFinder : TSqlFragmentVisitor
    {
        private bool _found;

        public static bool Contains(TSqlFragment? fragment)
        {
            if (fragment is null)
            {
                return false;
            }

            var finder = new ColumnFinder();
            fragment.Accept(finder);
            return finder._found;
        }

        public override void ExplicitVisit(ScalarSubquery node)
        {
        }

        public override void Visit(ColumnReferenceExpression node)
        {
            if (node.ColumnType == ColumnType.Regular && node.MultiPartIdentifier is not null)
            {
                _found = true;
            }
        }
    }
}
