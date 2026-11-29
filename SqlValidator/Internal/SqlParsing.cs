using System.Text;
using Microsoft.SqlServer.TransactSql.ScriptDom;

namespace SqlValidation.Internal;

/// <summary>Successfully parsed SQL plus everything the rule engines need.</summary>
internal sealed class SqlAnalysisContext
{
    public required TSqlScript Script { get; init; }

    /// <summary>Top-level statements of all batches, in script order.</summary>
    public required IReadOnlyList<TSqlStatement> Statements { get; init; }

    /// <summary>Lexical tokens produced by the parser (comments and whitespace included).</summary>
    public required IList<TSqlParserToken> Tokens { get; init; }

    /// <summary>OutSystems <c>{Entity}</c> placeholders that were rewritten to <c>[Entity]</c> before parsing.</summary>
    public required IReadOnlySet<string> PlaceholderNames { get; init; }
}

internal enum ParseFailureKind
{
    None,
    Payload,
    Complexity,
    Syntax,
    NoStatements,
}

internal sealed class ParseOutcome
{
    public SqlAnalysisContext? Context { get; private init; }
    public ParseFailureKind FailureKind { get; private init; }
    public string ErrorMessage { get; private init; } = string.Empty;
    public IReadOnlyList<SqlFinding> Findings { get; private init; } = [];

    public bool Success => Context is not null;

    public static ParseOutcome Ok(SqlAnalysisContext context) => new() { Context = context };

    public static ParseOutcome Fail(ParseFailureKind kind, string message, IReadOnlyList<SqlFinding> findings) =>
        new() { FailureKind = kind, ErrorMessage = message, Findings = findings };
}

/// <summary>
/// Syntactic front-end. ScriptDom performs lexical + syntactic analysis only (no semantic binding),
/// so every rule in this component is based exclusively on the AST and the token stream.
/// </summary>
internal static class SqlParsing
{
    /// <summary>4.5 MB (UTF-8) — keeps requests well below the 5.5 MB ODC External Logic payload limit.</summary>
    public const int MaxPayloadBytes = 4_718_592;

    /// <summary>Maximum parenthesis nesting accepted (protects the recursive-descent parser and visitors).</summary>
    public const int MaxParenthesisDepth = 200;

    /// <summary>Maximum number of block keywords (CASE/IF/BEGIN/WHILE) that may nest without parentheses.</summary>
    public const int MaxBlockKeywords = 5_000;

    /// <summary>Maximum number of chaining operators (AND/OR/arithmetic/UNION...) that build left-deep AST chains.</summary>
    public const int MaxChainOperators = 50_000;

    public const string PayloadErrorMessage = "SQL query is empty or exceeds the 4.5 MB payload safety limit.";
    public const string ComplexityErrorMessage = "SQL query exceeds the structural complexity safety limit (nesting depth or expression chain length).";
    public const string NoStatementsErrorMessage = "No executable SQL statement was found.";

    private const int MaxReportedSyntaxErrors = 10;

    public static bool IsPayloadAcceptable(string? sql) =>
        !string.IsNullOrWhiteSpace(sql) && Encoding.UTF8.GetByteCount(sql) <= MaxPayloadBytes;

    public static ParseOutcome Parse(string? sql)
    {
        if (!IsPayloadAcceptable(sql))
        {
            return ParseOutcome.Fail(ParseFailureKind.Payload, PayloadErrorMessage,
                [Finding(RuleCodes.PayloadLimit, Severity.Critical, PayloadErrorMessage, 0, 0)]);
        }

        var normalized = PlaceholderRewriter.ToBrackets(sql!, out var placeholders);
        var parser = new TSql160Parser(initialQuotedIdentifiers: true);

        // 1) Lexical pass (iterative, cannot overflow) to enforce structural limits before the recursive parser runs.
        IList<TSqlParserToken> lexTokens;
        using (var reader = new StringReader(normalized))
        {
            lexTokens = parser.GetTokenStream(reader, out _);
        }

        if (!WithinComplexityLimits(lexTokens))
        {
            return ParseOutcome.Fail(ParseFailureKind.Complexity, ComplexityErrorMessage,
                [Finding(RuleCodes.ComplexityLimit, Severity.Critical, ComplexityErrorMessage, 0, 0)]);
        }

        // 2) Syntactic pass: build the AST.
        TSqlFragment fragment;
        IList<ParseError> errors;
        using (var reader = new StringReader(normalized))
        {
            fragment = parser.Parse(reader, out errors);
        }

        if (errors is { Count: > 0 })
        {
            var first = errors[0];
            var message = $"Syntax error at line {first.Line}, column {first.Column}: {first.Message}" +
                          (errors.Count > 1 ? $" ({errors.Count} syntax errors in total)" : string.Empty);
            var findings = errors
                .Take(MaxReportedSyntaxErrors)
                .Select(e => Finding(RuleCodes.SyntaxError, Severity.Critical, $"Syntax error {e.Number}: {e.Message}", e.Line, e.Column))
                .ToList();
            return ParseOutcome.Fail(ParseFailureKind.Syntax, message, findings);
        }

        if (fragment is not TSqlScript script)
        {
            return ParseOutcome.Fail(ParseFailureKind.NoStatements, NoStatementsErrorMessage,
                [Finding(RuleCodes.NoStatements, Severity.High, NoStatementsErrorMessage, 0, 0)]);
        }

        var statements = script.Batches.SelectMany(b => b.Statements).ToList();
        if (statements.Count == 0)
        {
            return ParseOutcome.Fail(ParseFailureKind.NoStatements, NoStatementsErrorMessage,
                [Finding(RuleCodes.NoStatements, Severity.High, NoStatementsErrorMessage, 0, 0)]);
        }

        return ParseOutcome.Ok(new SqlAnalysisContext
        {
            Script = script,
            Statements = statements,
            Tokens = script.ScriptTokenStream ?? lexTokens,
            PlaceholderNames = placeholders,
        });
    }

    /// <summary>Converts a statement node into a readable kind, e.g. CreateTableStatement → "CREATE TABLE".</summary>
    public static string StatementKind(TSqlStatement statement)
    {
        var name = statement.GetType().Name;
        if (name.EndsWith("Statement", StringComparison.Ordinal))
        {
            name = name[..^"Statement".Length];
        }

        var sb = new StringBuilder(name.Length + 8);
        for (var i = 0; i < name.Length; i++)
        {
            if (i > 0 && char.IsUpper(name[i]) && char.IsLower(name[i - 1]))
            {
                sb.Append(' ');
            }

            sb.Append(char.ToUpperInvariant(name[i]));
        }

        return sb.ToString();
    }

    private static bool WithinComplexityLimits(IList<TSqlParserToken> tokens)
    {
        int depth = 0, blocks = 0, chains = 0;
        foreach (var token in tokens)
        {
            switch (token.TokenType)
            {
                case TSqlTokenType.LeftParenthesis:
                    if (++depth > MaxParenthesisDepth)
                    {
                        return false;
                    }

                    break;
                case TSqlTokenType.RightParenthesis:
                    depth = Math.Max(0, depth - 1);
                    break;
                case TSqlTokenType.Case:
                case TSqlTokenType.If:
                case TSqlTokenType.Begin:
                case TSqlTokenType.While:
                    if (++blocks > MaxBlockKeywords)
                    {
                        return false;
                    }

                    break;
                case TSqlTokenType.And:
                case TSqlTokenType.Or:
                case TSqlTokenType.Plus:
                case TSqlTokenType.Minus:
                case TSqlTokenType.Star:
                case TSqlTokenType.Divide:
                case TSqlTokenType.PercentSign:
                case TSqlTokenType.Union:
                case TSqlTokenType.Except:
                case TSqlTokenType.Intersect:
                    if (++chains > MaxChainOperators)
                    {
                        return false;
                    }

                    break;
            }
        }

        return true;
    }

    internal static SqlFinding Finding(string rule, string severity, string message, int line, int column) =>
        new() { RuleCode = rule, Severity = severity, Message = message, Line = line, Column = column };
}
