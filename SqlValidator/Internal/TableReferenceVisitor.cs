using Microsoft.SqlServer.TransactSql.ScriptDom;

namespace SqlValidation.Internal;

internal sealed record TableRef(string DisplayName, string? Database, string? Schema, string BaseName, TSqlFragment At)
{
    private static readonly HashSet<string> SystemSchemas = new(StringComparer.OrdinalIgnoreCase) { "sys", "INFORMATION_SCHEMA" };

    private static readonly HashSet<string> SystemDatabases = new(StringComparer.OrdinalIgnoreCase) { "master", "msdb", "model" };

    private static readonly HashSet<string> LegacyCatalogViews = new(StringComparer.OrdinalIgnoreCase)
    {
        "sysobjects", "syscolumns", "sysusers", "sysdatabases", "syslogins", "sysxlogins", "sysprocesses",
        "syscomments", "sysservers", "sysindexes", "systypes", "sysmembers", "syspermissions",
    };

    /// <summary>sys.*, INFORMATION_SCHEMA.*, ossys_* (OutSystems platform tables), legacy sys* views or system databases.</summary>
    public bool IsSystemObject =>
        (Schema is not null && SystemSchemas.Contains(Schema)) ||
        (Database is not null && SystemDatabases.Contains(Database)) ||
        BaseName.StartsWith("ossys_", StringComparison.OrdinalIgnoreCase) ||
        LegacyCatalogViews.Contains(BaseName);
}

/// <summary>
/// Collects every <see cref="NamedTableReference"/> (FROM, JOIN, INSERT/UPDATE/DELETE/MERGE targets...).
/// CTE names and alias-only references (e.g. <c>UPDATE o ... FROM Orders o</c>) are excluded.
/// </summary>
internal sealed class TableReferenceVisitor : TSqlFragmentVisitor
{
    private readonly List<(SchemaObjectName Name, TSqlFragment At, bool HasAlias)> _raw = [];
    private readonly HashSet<string> _cteNames = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _aliases = new(StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyList<TableRef> Collect(TSqlFragment fragment)
    {
        var visitor = new TableReferenceVisitor();
        fragment.Accept(visitor);
        return visitor.Build();
    }

    public override void Visit(CommonTableExpression node)
    {
        if (node.ExpressionName?.Value is { } name)
        {
            _cteNames.Add(name);
        }
    }

    public override void Visit(TableReferenceWithAlias node)
    {
        if (node.Alias?.Value is { } alias)
        {
            _aliases.Add(alias);
        }
    }

    public override void Visit(NamedTableReference node)
    {
        if (node.SchemaObject is not null)
        {
            _raw.Add((node.SchemaObject, node, node.Alias is not null));
        }
    }

    // Table-valued functions such as sys.fn_my_permissions(...) — tracked for the system-object check.
    public override void Visit(SchemaObjectFunctionTableReference node)
    {
        if (node.SchemaObject is not null)
        {
            _raw.Add((node.SchemaObject, node, true));
        }
    }

    private List<TableRef> Build()
    {
        var result = new List<TableRef>(_raw.Count);
        foreach (var (name, at, hasAlias) in _raw)
        {
            var baseName = name.BaseIdentifier?.Value;
            if (string.IsNullOrEmpty(baseName))
            {
                continue;
            }

            var singlePart = name.Identifiers.Count == 1;
            if (singlePart && (_cteNames.Contains(baseName) || (!hasAlias && _aliases.Contains(baseName))))
            {
                continue;
            }

            var server = name.ServerIdentifier?.Value;
            var database = name.DatabaseIdentifier?.Value;
            var schema = name.SchemaIdentifier?.Value;

            var display = baseName;
            if (schema is not null)
            {
                display = $"{schema}.{display}";
            }

            if (database is not null)
            {
                display = schema is null ? $"{database}..{display}" : $"{database}.{display}";
            }

            if (server is not null)
            {
                display = $"{server}.{display}";
            }

            result.Add(new TableRef(display, database, schema, baseName, at));
        }

        return result;
    }
}

/// <summary>Parsed <c>allowedTablesCsv</c>. Entries: <c>Orders</c>, <c>dbo.Orders</c>, <c>{Orders}</c>, <c>[Sales].*</c>.</summary>
internal sealed class TableAllowlist
{
    private readonly HashSet<string> _baseNames = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _qualified = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _schemas = new(StringComparer.OrdinalIgnoreCase);

    private TableAllowlist()
    {
    }

    public bool IsEmpty => _baseNames.Count == 0 && _qualified.Count == 0 && _schemas.Count == 0;

    public static TableAllowlist Parse(string? csv)
    {
        var list = new TableAllowlist();
        if (string.IsNullOrWhiteSpace(csv))
        {
            return list;
        }

        foreach (var rawEntry in csv.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var parts = rawEntry.Split('.', StringSplitOptions.TrimEntries)
                .Select(p => p.Trim('[', ']', '"', '{', '}', '`'))
                .ToArray();
            if (parts.Length == 0 || parts.Any(string.IsNullOrEmpty))
            {
                continue;
            }

            if (parts.Length == 1)
            {
                list._baseNames.Add(parts[0]);
            }
            else if (parts[^1] == "*")
            {
                list._schemas.Add(parts[^2]);
            }
            else
            {
                list._qualified.Add($"{parts[^2]}.{parts[^1]}");
            }
        }

        return list;
    }

    public bool Allows(TableRef table) =>
        _baseNames.Contains(table.BaseName) ||
        (table.Schema is not null && (_qualified.Contains($"{table.Schema}.{table.BaseName}") || _schemas.Contains(table.Schema)));
}
