using System.Globalization;
using Microsoft.SqlServer.TransactSql.ScriptDom;

namespace SqlValidation.Internal;

internal enum TautologyKind
{
    /// <summary>The whole WHERE condition is constant TRUE, e.g. <c>WHERE 1 = 1</c>.</summary>
    WholeCondition,

    /// <summary>An OR branch is constant TRUE, e.g. <c>WHERE Id = @id OR 'a' = 'a'</c> (classic injection).</summary>
    OrBranch,
}

internal sealed record TautologyHit(TautologyKind Kind, TSqlFragment At);

/// <summary>
/// Detects always-TRUE conditions in WHERE clauses by evaluating constant comparisons found in
/// <see cref="BooleanComparisonExpression"/> and <see cref="BooleanBinaryExpression"/> trees using
/// three-valued logic (TRUE / FALSE / UNKNOWN). Conditions such as <c>WHERE 1=1 AND x=@p</c>
/// (the common dynamic-SQL builder idiom) evaluate to UNKNOWN and are therefore not reported.
/// </summary>
internal sealed class TautologyVisitor : TSqlFragmentVisitor
{
    private readonly List<TautologyHit> _hits = [];

    public IReadOnlyList<TautologyHit> Hits => _hits;

    public override void Visit(WhereClause node)
    {
        if (node.SearchCondition is null)
        {
            return;
        }

        // One memoised evaluator per condition keeps the analysis linear even for very long AND/OR chains.
        var evaluator = new Evaluator();
        if (evaluator.Eval(node.SearchCondition) == true)
        {
            _hits.Add(new TautologyHit(evaluator.ContainsTrueOrBranch(node.SearchCondition) ? TautologyKind.OrBranch : TautologyKind.WholeCondition, node));
            return;
        }

        CollectOrBranches(node.SearchCondition, evaluator);
    }

    /// <summary>True when the condition as a whole always evaluates to TRUE (filters nothing).</summary>
    public static bool IsAlwaysTrue(BooleanExpression? condition) => condition is not null && Evaluate(condition) == true;

    /// <summary>Three-valued evaluation: true / false / null (unknown, i.e. depends on data).</summary>
    internal static bool? Evaluate(BooleanExpression expression) => new Evaluator().Eval(expression);

    private void CollectOrBranches(BooleanExpression expression, Evaluator evaluator)
    {
        switch (expression)
        {
            case BooleanParenthesisExpression p:
                CollectOrBranches(p.Expression, evaluator);
                break;
            case BooleanBinaryExpression { BinaryExpressionType: BooleanBinaryExpressionType.Or } orExpr
                when evaluator.Eval(orExpr) == true:
                _hits.Add(new TautologyHit(TautologyKind.OrBranch, orExpr));
                break;
            case BooleanBinaryExpression b:
                CollectOrBranches(b.FirstExpression, evaluator);
                CollectOrBranches(b.SecondExpression, evaluator);
                break;
        }
    }

    private sealed class Evaluator
    {
        private readonly Dictionary<BooleanExpression, bool?> _memo = new(ReferenceEqualityComparer.Instance);

        public bool ContainsTrueOrBranch(BooleanExpression expression) => expression switch
        {
            BooleanParenthesisExpression p => ContainsTrueOrBranch(p.Expression),
            BooleanBinaryExpression { BinaryExpressionType: BooleanBinaryExpressionType.Or } orExpr =>
                Eval(orExpr.FirstExpression) == true || Eval(orExpr.SecondExpression) == true ||
                ContainsTrueOrBranch(orExpr.FirstExpression) || ContainsTrueOrBranch(orExpr.SecondExpression),
            BooleanBinaryExpression b => ContainsTrueOrBranch(b.FirstExpression) || ContainsTrueOrBranch(b.SecondExpression),
            _ => false,
        };

        public bool? Eval(BooleanExpression expression)
        {
            if (_memo.TryGetValue(expression, out var cached))
            {
                return cached;
            }

            var value = expression switch
            {
                BooleanParenthesisExpression p => Eval(p.Expression),
                BooleanNotExpression n => !Eval(n.Expression),
                BooleanBinaryExpression b => Combine(b.BinaryExpressionType, Eval(b.FirstExpression), Eval(b.SecondExpression)),
                _ => EvaluateLeaf(expression),
            };
            _memo[expression] = value;
            return value;
        }

        private static bool? Combine(BooleanBinaryExpressionType type, bool? left, bool? right) =>
            type == BooleanBinaryExpressionType.And
                ? (left == false || right == false ? false : left == true && right == true ? true : null)
                : (left == true || right == true ? true : left == false && right == false ? false : null);
    }

    private static bool? EvaluateLeaf(BooleanExpression expression)
    {
        switch (expression)
        {

            case BooleanComparisonExpression c:
                return EvaluateComparison(c);
            case BooleanIsNullExpression isNull when Constant.TryGet(isNull.Expression, out var v):
                return v.IsNull != isNull.IsNot;
            case InPredicate { Subquery: null } inPredicate when Constant.TryGet(inPredicate.Expression, out var probe) && !probe.IsNull:
                {
                    var any = false;
                    foreach (var value in inPredicate.Values)
                    {
                        if (!Constant.TryGet(value, out var candidate))
                        {
                            return null;
                        }

                        any |= Constant.Compare(probe, candidate) == 0;
                    }

                    return any != inPredicate.NotDefined;
                }

            case BooleanTernaryExpression t when Constant.TryGet(t.FirstExpression, out var x) &&
                                                  Constant.TryGet(t.SecondExpression, out var lo) &&
                                                  Constant.TryGet(t.ThirdExpression, out var hi):
                {
                    var cLo = Constant.Compare(x, lo);
                    var cHi = Constant.Compare(x, hi);
                    if (cLo is null || cHi is null)
                    {
                        return null;
                    }

                    var between = cLo >= 0 && cHi <= 0;
                    return t.TernaryExpressionType == BooleanTernaryExpressionType.Between ? between : !between;
                }

            case LikePredicate like when Constant.TryGet(like.FirstExpression, out var subject) && !subject.IsNull &&
                                         Constant.TryGet(like.SecondExpression, out var pattern) && pattern.Text == "%":
                return !like.NotDefined;
            default:
                return null;
        }
    }

    private static bool? EvaluateComparison(BooleanComparisonExpression c)
    {
        if (Constant.TryGet(c.FirstExpression, out var left) && Constant.TryGet(c.SecondExpression, out var right))
        {
            var cmp = Constant.Compare(left, right);
            if (cmp is null)
            {
                return null;
            }

            return c.ComparisonType switch
            {
                BooleanComparisonType.Equals => cmp == 0,
                BooleanComparisonType.NotEqualToBrackets or BooleanComparisonType.NotEqualToExclamation => cmp != 0,
                BooleanComparisonType.GreaterThan => cmp > 0,
                BooleanComparisonType.NotLessThan => cmp >= 0,
                BooleanComparisonType.LessThan => cmp < 0,
                BooleanComparisonType.NotGreaterThan => cmp <= 0,
                BooleanComparisonType.GreaterThanOrEqualTo => cmp >= 0,
                BooleanComparisonType.LessThanOrEqualTo => cmp <= 0,
                _ => null,
            };
        }

        // Self-comparison of the same column/variable (e.g. Name = Name) is a known tautology trick.
        if (SameReference(c.FirstExpression, c.SecondExpression))
        {
            return c.ComparisonType switch
            {
                BooleanComparisonType.Equals or BooleanComparisonType.GreaterThanOrEqualTo or
                    BooleanComparisonType.LessThanOrEqualTo or BooleanComparisonType.NotLessThan or
                    BooleanComparisonType.NotGreaterThan => true,
                BooleanComparisonType.NotEqualToBrackets or BooleanComparisonType.NotEqualToExclamation or
                    BooleanComparisonType.GreaterThan or BooleanComparisonType.LessThan => false,
                _ => null,
            };
        }

        return null;
    }

    private static bool SameReference(ScalarExpression a, ScalarExpression b)
    {
        a = Unwrap(a);
        b = Unwrap(b);
        return (a, b) switch
        {
            (ColumnReferenceExpression ca, ColumnReferenceExpression cb)
                when ca.ColumnType == ColumnType.Regular && cb.ColumnType == ColumnType.Regular &&
                     ca.MultiPartIdentifier is not null && cb.MultiPartIdentifier is not null =>
                ca.MultiPartIdentifier.Identifiers.Select(i => i.Value)
                    .SequenceEqual(cb.MultiPartIdentifier.Identifiers.Select(i => i.Value), StringComparer.OrdinalIgnoreCase),
            (VariableReference va, VariableReference vb) => string.Equals(va.Name, vb.Name, StringComparison.OrdinalIgnoreCase),
            _ => false,
        };
    }

    private static ScalarExpression Unwrap(ScalarExpression e)
    {
        while (e is ParenthesisExpression p)
        {
            e = p.Expression;
        }

        return e;
    }

    /// <summary>A compile-time constant scalar (number, string or NULL).</summary>
    internal readonly record struct Constant(bool IsNull, decimal? Number, string? Text)
    {
        public static bool TryGet(ScalarExpression? expression, out Constant value)
        {
            value = default;
            switch (expression)
            {
                case null:
                    return false;
                case NullLiteral:
                    value = new Constant(true, null, null);
                    return true;
                case StringLiteral s:
                    value = new Constant(false, null, s.Value ?? string.Empty);
                    return true;
                case IntegerLiteral or NumericLiteral or MoneyLiteral or RealLiteral:
                    {
                        var raw = ((Literal)expression).Value?.TrimStart('$') ?? string.Empty;
                        if (decimal.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out var number))
                        {
                            value = new Constant(false, number, null);
                            return true;
                        }

                        return false;
                    }

                case ParenthesisExpression p:
                    return TryGet(p.Expression, out value);
                case UnaryExpression u when TryGet(u.Expression, out var inner) && inner.Number is not null:
                    value = u.UnaryExpressionType switch
                    {
                        UnaryExpressionType.Negative => inner with { Number = -inner.Number },
                        UnaryExpressionType.Positive => inner,
                        _ => default,
                    };
                    return value.Number is not null;
                case BinaryExpression b when TryGet(b.FirstExpression, out var l) && TryGet(b.SecondExpression, out var r):
                    return TryCombine(b.BinaryExpressionType, l, r, out value);
                default:
                    return false;
            }
        }

        private static bool TryCombine(BinaryExpressionType op, Constant l, Constant r, out Constant value)
        {
            value = default;
            if (l.IsNull || r.IsNull)
            {
                value = new Constant(true, null, null);
                return true;
            }

            if (l.Text is not null && r.Text is not null && op == BinaryExpressionType.Add)
            {
                value = new Constant(false, null, l.Text + r.Text);
                return true;
            }

            if (l.Number is not { } a || r.Number is not { } b)
            {
                return false;
            }

            try
            {
                decimal? result = op switch
                {
                    BinaryExpressionType.Add => a + b,
                    BinaryExpressionType.Subtract => a - b,
                    BinaryExpressionType.Multiply => a * b,
                    BinaryExpressionType.Divide when b != 0 => a / b,
                    BinaryExpressionType.Modulo when b != 0 => a % b,
                    _ => null,
                };
                if (result is null)
                {
                    return false;
                }

                value = new Constant(false, result, null);
                return true;
            }
            catch (OverflowException)
            {
                return false;
            }
        }

        /// <summary>Compares two constants; null means UNKNOWN (NULL involved or incomparable types).</summary>
        public static int? Compare(Constant a, Constant b)
        {
            if (a.IsNull || b.IsNull)
            {
                return null;
            }

            if (a.Number is { } na && b.Number is { } nb)
            {
                return na.CompareTo(nb);
            }

            if (a.Text is not null && b.Text is not null)
            {
                // Default SQL Server collations are case-insensitive and ignore trailing spaces.
                return string.Compare(a.Text.TrimEnd(' '), b.Text.TrimEnd(' '), StringComparison.OrdinalIgnoreCase);
            }

            // Implicit conversion: '1' = 1.
            var text = a.Text ?? b.Text;
            if (decimal.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var converted))
            {
                return a.Number is { } n1 ? n1.CompareTo(converted) : converted.CompareTo(b.Number!.Value);
            }

            return null;
        }
    }
}
