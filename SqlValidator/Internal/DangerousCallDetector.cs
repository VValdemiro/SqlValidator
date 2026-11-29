using Microsoft.SqlServer.TransactSql.ScriptDom;

namespace SqlValidation.Internal;

/// <summary>
/// Detects dangerous procedures/functions (SEC-004) and time-based injection primitives (SEC-005)
/// using both the AST and the lexical token stream (tokens inside string literals and comments are ignored).
/// </summary>
internal static class DangerousCallDetector
{
    private static readonly HashSet<string> DangerousNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "xp_cmdshell", "sp_executesql", "sp_execute", "sp_prepexec", "openrowset", "opendatasource", "openquery",
        "sp_oacreate", "sp_oamethod", "sp_oagetproperty", "sp_oasetproperty", "sp_configure", "sp_addextendedproc",
        "sp_makewebtask", "sp_addlogin", "sp_addsrvrolemember", "sp_addrolemember", "sp_password", "sp_send_dbmail",
        "sp_start_job", "sp_add_job", "sp_execute_external_script", "sp_addlinkedserver", "sp_dropextendedproc",
    };

    public static void Detect(SqlAnalysisContext context, FindingCollector findings)
    {
        foreach (var token in context.Tokens)
        {
            if (token.TokenType is TSqlTokenType.AsciiStringLiteral or TSqlTokenType.UnicodeStringLiteral or
                TSqlTokenType.SingleLineComment or TSqlTokenType.MultilineComment or TSqlTokenType.WhiteSpace)
            {
                continue;
            }

            var text = token.Text?.Trim('[', ']', '"');
            if (string.IsNullOrEmpty(text))
            {
                continue;
            }

            if (DangerousNames.Contains(text) || text.StartsWith("xp_", StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(RuleCodes.DangerousCall, Severity.Critical,
                    $"Dangerous procedure/function '{text.ToLowerInvariant()}' detected (command execution, dynamic SQL or external data access).",
                    token.Line, token.Column);
            }
        }

        var visitor = new Visitor(findings);
        context.Script.Accept(visitor);
    }

    private sealed class Visitor(FindingCollector findings) : TSqlFragmentVisitor
    {
        public override void Visit(WaitForStatement node) =>
            findings.Add(RuleCodes.TimeDelay, Severity.Critical,
                "WAITFOR DELAY/TIME detected; commonly used for time-based blind SQL injection and resource exhaustion.", node);

        public override void Visit(ExecutableStringList node) =>
            findings.Add(RuleCodes.DangerousCall, Severity.Critical,
                "Dynamic SQL execution (EXEC of a string/variable) detected; the executed text cannot be validated.", node);

        public override void Visit(BulkInsertStatement node) =>
            findings.Add(RuleCodes.DangerousCall, Severity.Critical,
                "BULK INSERT reads files from the database server file system.", node);
    }
}
