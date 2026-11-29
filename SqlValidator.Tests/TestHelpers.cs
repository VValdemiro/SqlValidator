using Microsoft.Extensions.Logging;

namespace SqlValidation.Tests;

internal static class TestHelpers
{
    public static bool Has(this SqlValidationResult result, string ruleCode) =>
        result.Findings.Any(f => f.RuleCode == ruleCode);

    public static SqlFinding Get(this SqlValidationResult result, string ruleCode) =>
        result.Findings.First(f => f.RuleCode == ruleCode);

    public static string Describe(this SqlValidationResult result) =>
        string.Join(" | ", result.Findings.Select(f => $"{f.RuleCode}/{f.Severity}@{f.Line}:{f.Column} {f.Message}")) +
        (string.IsNullOrEmpty(result.ErrorMessage) ? string.Empty : $" | ERROR: {result.ErrorMessage}");
}

/// <summary>Captures every formatted log line so tests can assert that SQL text is never logged.</summary>
internal sealed class CapturingLogger : ILogger
{
    public List<string> Messages { get; } = [];

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
    {
        lock (Messages)
        {
            Messages.Add(formatter(state, exception));
        }
    }
}
