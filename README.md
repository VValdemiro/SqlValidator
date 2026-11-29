# SQL Validator — OutSystems ODC External Logic

**SQL Validator** is a DevSecOps External Library for **OutSystems Developer Cloud (ODC)** that parses SQL into an
Abstract Syntax Tree (AST) and checks it for **SQL injection**, **unsafe data modification** and **performance
anti-patterns**. It is built for dynamic Advanced SQL and for **Text-to-SQL / AI agent** flows, where SQL produced at
runtime should be checked before it runs.

- 100% offline: it does not call any cloud service. Parsing is done in-process with
  [Microsoft ScriptDom](https://www.nuget.org/packages/Microsoft.SqlServer.TransactSql.ScriptDom) (`TSql160Parser`).
- AST-based: rules inspect parsed syntax nodes and lexical tokens instead of using regular expressions over raw text.
  Keywords inside string literals or comments are not treated as code.
- Deterministic results that machines can read: every action returns typed structures plus a `JsonOutput` string
  that can be passed to an AI agent or written to a log.

| | |
|---|---|
| ODC library name | `SqlValidator` (ODC does not allow spaces in the library name — error `OS-ELG-MODL-05021`) |
| Target framework | `.NET 10` (`net10.0`), published for `linux-x64` (framework-dependent) |
| SQL dialect | T-SQL (SQL Server 2022 grammar, `TSql160Parser`) |
| Dependencies | `Microsoft.SqlServer.TransactSql.ScriptDom`, `OutSystems.ExternalLibraries.SDK`, `Microsoft.Extensions.Logging.Abstractions` |

---

## Server Actions

All five actions **parse first**. If the SQL has a syntax error, the action stops immediately and returns
`IsValid = False`, `IsSafe = False`, `RiskScore = 100`, a `SYN-001` finding and an `ErrorMessage` such as
`Syntax error at line 1, column 10: Incorrect syntax near 'FORM'.`

### 1. `ValidateReadOnlyQuery(sqlQuery, allowMultipleStatements = False)` → `SqlValidationResult`

Checks that **every** statement is a `SELECT`. CTEs (`WITH ... SELECT`) are allowed. Use it as the gate before
running SQL that an AI agent generated.

- Blocks any `INSERT`, `UPDATE`, `DELETE`, `MERGE`, `DROP`, `TRUNCATE`, `ALTER`, `CREATE`, `EXEC`, `GRANT`, and any
  other non-`SELECT` statement (`SEC-001`, CRITICAL).
- Blocks `SELECT ... INTO`, because it creates a table (`SEC-001`).
- Blocks more than one statement unless `allowMultipleStatements = True` (`SEC-002`).
- As an extra layer of defence, it also blocks dangerous calls that can appear inside a `SELECT`, such as
  `OPENROWSET`, `xp_*` and `WAITFOR` (`SEC-004`, `SEC-005`).

### 2. `InspectSqlSecurity(sqlQuery, allowedTablesCsv = "")` → `SqlValidationResult`

Looks for SQL-injection patterns and high-risk constructs:

- Stacked statements (`...; DROP TABLE Users`): `SEC-002`.
- Tautologies in `WHERE` clauses, found by a dedicated `TautologyVisitor`: `1 = 1`, `'a' = 'a'`,
  `1 = 2 OR 1 = 1`, `Name = Name`, `2 > 1`, `1 IN (1,2)`, `5 BETWEEN 1 AND 10`, and similar: `SEC-003`.
  The visitor uses three-valued logic (TRUE / FALSE / UNKNOWN). The common dynamic-SQL builder idiom
  `WHERE 1 = 1 AND Col = @p` evaluates to UNKNOWN, so it is **not** reported.
- Dangerous procedures and functions: `xp_cmdshell`, `xp_*`, `sp_executesql`, `OPENROWSET`, `OPENDATASOURCE`,
  `OPENQUERY`, `sp_OACreate`, `sp_configure`, dynamic `EXEC('...')`, `BULK INSERT`: `SEC-004`.
- `WAITFOR DELAY` / `WAITFOR TIME`, which attackers use for time-based blind injection: `SEC-005`.
- System and platform objects: `sys.*`, `INFORMATION_SCHEMA.*`, `ossys_*`, legacy `sysobjects`-style views, and the
  `master`/`msdb`/`model` databases. These are **always** blocked: `SEC-007`.
- **Allowlist**: when `allowedTablesCsv` is not empty, every table that is referenced must appear in the list
  (`SEC-006`). CTE names and aliases are recognised and are not checked against the list.
- SQL comments (`--`, `/* */`), which are often used to cut off the rest of an injected query: `SEC-008` (MEDIUM).

Allowlist entry formats: `Orders`, `dbo.Orders`, `[dbo].[Orders]`, `{Orders}`, `Sales.*` (whole schema).
Entries are separated by `,` or `;`.

### 3. `ValidateDmlSafety(sqlQuery, allowInsert = True, allowUpdate = True, allowDelete = True)` → `SqlValidationResult`

- `UPDATE` / `DELETE` **without `WHERE`**: `SEC-011`, CRITICAL. The check reads
  `UpdateSpecification.WhereClause` and `DeleteSpecification.WhereClause`.
- `UPDATE` / `DELETE` with an **always-TRUE `WHERE`**, such as `WHERE 1=1` or `WHERE Id = @Id OR 1=1`. This reuses
  the `TautologyVisitor`: `SEC-012`, CRITICAL.
- `TRUNCATE TABLE` (`SEC-013`) and any `DROP ...` (`SEC-014`) are **always** blocked.
- DML kinds that the flags disallow, including `MERGE` actions: `SEC-010`.
- Schema changes (`CREATE` / `ALTER`): `SEC-015`, HIGH.
- Statements nested inside `IF`, `BEGIN ... END` and `TRY ... CATCH` blocks are checked too.

### 4. `AnalyzeQueryPerformance(sqlQuery)` → `SqlValidationResult`

The `PerformanceVisitor` reports:

| Code | Pattern | Notes |
|---|---|---|
| `PERF-001` | `SELECT *` | Ignored inside `EXISTS (SELECT * ...)` |
| `PERF-002` | `SELECT` with a `FROM` but no `TOP` and no `OFFSET ... FETCH` | Single-row aggregates such as `SELECT COUNT(*) FROM T` are not reported |
| `PERF-003` | `LIKE '%...'` / `LIKE '_...'` (also `'%' + @x`) | Prevents index seeks |
| `PERF-004` | `WITH (NOLOCK)`, `READUNCOMMITTED`, `SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED` | Dirty, duplicated or missing rows |
| `PERF-005` | Function applied to a column in `WHERE`, such as `YEAR(CreatedAt) = 2026`, `CAST(Col AS DATE)`, `ISNULL(Col, 0)`, `LEFT(Col, 3)` | Makes the predicate non-SARGable. The date-part argument of `DATEADD`/`DATEDIFF` is ignored |

Performance findings are MEDIUM. They change `RiskScore` but do not make `IsSafe` false.

### 5. `FormatAndExtractTables(sqlQuery)` → `SqlFormatAndMetadataResult`

- Formats and indents the SQL from the AST with `Sql160ScriptGenerator`. Keywords are upper-cased and clauses are
  aligned. Comments are not kept, because they are not part of the AST.
- `ReferencedTables`: a unique list of every `NamedTableReference`, sorted case-insensitively, with the schema
  included when present (for example `dbo.Customers`, `Sales.Orders`). CTE names and alias-only targets such as
  `UPDATE o ... FROM Orders o` are excluded.
- `StatementTypes` and `JsonOutput`.

---

## Structures

**`SqlFinding`**: `RuleCode` (Text), `Severity` (Text: `CRITICAL` | `HIGH` | `MEDIUM` | `INFO`), `Message` (Text),
`Line` (Integer), `Column` (Integer).

**`SqlValidationResult`**: `IsValid`, `IsSafe`, `RiskScore` (0–100), `StatementCount`, `StatementTypes`
(List of Text, e.g. `SELECT`, `DROP TABLE`), `Findings` (List of `SqlFinding`), `ErrorMessage`, `JsonOutput`.

**`SqlFormatAndMetadataResult`**: `IsSuccess`, `FormattedSql`, `StatementTypes`, `ReferencedTables`, `ErrorMessage`,
`JsonOutput`.

- `IsValid`: the SQL parsed without syntax errors.
- `IsSafe`: no finding has CRITICAL or HIGH severity.
- `RiskScore`: the sum of severity weights, capped at 100. CRITICAL = 40, HIGH = 25, MEDIUM = 10, INFO = 2.
  Any input, syntax or internal error gives 100.

---

## Rule code reference

| Code | Severity | Action(s) | Description |
|---|---|---|---|
| `SYS-001` | CRITICAL | all | Empty/null SQL, or payload > 4.5 MB (UTF-8) |
| `SYS-002` | CRITICAL | all | Structural complexity limit exceeded (see below) |
| `SYS-003` | CRITICAL | all | Unexpected internal error (the action never throws) |
| `SYN-001` | CRITICAL | all | Syntax error (with line and column) |
| `SYN-002` | HIGH | all | No executable statement found (e.g. only comments) |
| `SEC-001` | CRITICAL | ReadOnly | Statement is not a read-only `SELECT` (includes `SELECT INTO`) |
| `SEC-002` | CRITICAL | ReadOnly, Security | Multiple / stacked statements |
| `SEC-003` | CRITICAL / HIGH | Security | Tautological `OR` branch (CRITICAL) / whole `WHERE` always TRUE (HIGH) |
| `SEC-004` | CRITICAL | ReadOnly, Security | Dangerous procedure/function, dynamic `EXEC`, `BULK INSERT` |
| `SEC-005` | CRITICAL | ReadOnly, Security | `WAITFOR DELAY/TIME` |
| `SEC-006` | HIGH | Security | Table not in allowlist |
| `SEC-007` | CRITICAL | Security | System / platform object access |
| `SEC-008` | MEDIUM | Security | SQL comment present |
| `SEC-010` | CRITICAL | DmlSafety | DML kind not allowed (INSERT / UPDATE / DELETE / MERGE action) |
| `SEC-011` | CRITICAL | DmlSafety | `UPDATE` / `DELETE` without `WHERE` |
| `SEC-012` | CRITICAL | DmlSafety | `UPDATE` / `DELETE` with always-TRUE `WHERE` |
| `SEC-013` | CRITICAL | DmlSafety | `TRUNCATE TABLE` |
| `SEC-014` | CRITICAL | DmlSafety | `DROP ...` |
| `SEC-015` | HIGH | DmlSafety | DDL (`CREATE` / `ALTER`) in a DML flow |
| `PERF-001` … `PERF-005` | MEDIUM | Performance | See the performance table above |

Finding messages **never** contain literal values from the SQL. They contain only identifiers (table or procedure
names) and rule text.

---

## ODC limits and safety guards

| Guard | Value | Why |
|---|---|---|
| Max input payload | **4.5 MB** (4,718,592 UTF-8 bytes) | ODC External Logic has a 5.5 MB request/response payload limit. The check runs before parsing, never throws, and returns `ErrorMessage = "SQL query is empty or exceeds the 4.5 MB payload safety limit."` |
| Max parenthesis nesting | 200 | Protects the recursive-descent parser |
| Max `CASE`/`IF`/`BEGIN`/`WHILE` keywords | 5,000 | These constructs can nest without parentheses |
| Max chaining operators (`AND`/`OR`/arithmetic/`UNION`…) | 50,000 | Long left-deep chains make deep ASTs |
| Analysis thread stack | 256 MB (reserved) | ScriptDom visitors and the script generator are recursive, so a deep AST must not crash the ODC container |

The structural limits are checked with a lexical token pass, which cannot overflow the stack, **before** the AST is
built. Inputs over a limit return `SYS-002`. Every analysis action is linear in input size. Measured at the
worst-case limits, an analysis action takes about 1 s. `FormatAndExtractTables` can take a few seconds, because the
ScriptDom generator is slower on very long expression chains.

### Syntactic boundary

ScriptDom only does **lexical and syntactic** analysis. It has no database connection and no catalog. This
component therefore does **not** detect semantic errors such as duplicate variable declarations, columns that do
not exist, or wrong data types. Every rule is based only on the AST structure and the token stream.

### Logging

The ODC runtime injects an `ILogger` through the `SqlValidator(ILogger logger)` constructor. Only operational
metrics are logged: action name, statement count, finding count, whether there was a syntax error, `IsSafe`,
risk score, elapsed time, and the exception type on failure. **The SQL text and literal values are never logged.**
A public parameterless constructor, `SqlValidator()`, delegates to `NullLogger.Instance` for unit tests.

---

## OutSystems Advanced SQL placeholders

ODC Advanced SQL writes entities as `{Entity}`, which is not valid T-SQL. Before parsing, SQL Validator rewrites
every `{Identifier}` outside literals and comments to `[Identifier]`. The rewrite keeps the same length, so line and
column numbers stay accurate. `FormatAndExtractTables` restores the braces in `FormattedSql`, and
`ReferencedTables` returns the plain entity name (`Orders`).

```sql
SELECT TOP 50 {Orders}.[Id], {Orders}.[Total]
FROM {Orders}
WHERE {Orders}.[CustomerId] = @CustomerId
```

---

## Usage examples (ODC)

### Gating an AI agent (Text-to-SQL)

```
LLM generates SqlText
  └─► SQL_Validator.ValidateReadOnlyQuery(SqlText)
        If Result.IsValid and Result.IsSafe
          └─► SQL_Validator.InspectSqlSecurity(SqlText, "Orders,Customers,Products")
                If Result.IsSafe → execute (read-only DB user, parameterised)
                Else             → return Result.JsonOutput to the agent as feedback and retry
        Else → reject / log Result.Findings
```

### Example output: `InspectSqlSecurity`

Input: `SELECT * FROM Users WHERE Name = '' OR 1=1; DROP TABLE Users; --` with `allowedTablesCsv = "Users"`

```json
{
  "isValid": true, "isSafe": false, "riskScore": 90, "statementCount": 2,
  "statementTypes": ["SELECT", "DROP TABLE"],
  "findings": [
    {"ruleCode": "SEC-003", "severity": "CRITICAL", "message": "Tautological OR condition (always TRUE, e.g. OR 1=1) detected in WHERE clause; classic SQL injection pattern.", "line": 1, "column": 21},
    {"ruleCode": "SEC-002", "severity": "CRITICAL", "message": "2 statements found; stacked/multiple statements are not allowed (e.g. '; DROP ...' injection).", "line": 1, "column": 45},
    {"ruleCode": "SEC-008", "severity": "MEDIUM", "message": "SQL comment detected; comments are often used to truncate the remainder of an injected query.", "line": 1, "column": 63}
  ],
  "errorMessage": ""
}
```

### Example output: `FormatAndExtractTables`

Input:
`select o.Id, c.Name from {Orders} o join dbo.Customers c on c.Id=o.CustomerId where o.Total > @Min and c.Active = 1 order by o.Id`

```sql
SELECT   o.Id,
         c.Name
FROM     {Orders} AS o
         INNER JOIN
         dbo.Customers AS c
         ON c.Id = o.CustomerId
WHERE    o.Total > @Min
         AND c.Active = 1
ORDER BY o.Id;
```

`ReferencedTables = ["dbo.Customers", "Orders"]`, `StatementTypes = ["SELECT"]`

### Example: DML safety

| SQL | Result |
|---|---|
| `UPDATE Orders SET Status = 'X' WHERE Id = @Id` | Safe |
| `UPDATE Orders SET Status = 'X'` | `SEC-011` CRITICAL |
| `DELETE FROM Orders WHERE 1 = 1` | `SEC-012` CRITICAL |
| `TRUNCATE TABLE Orders` | `SEC-013` CRITICAL (always) |
| `IF @Purge = 1 BEGIN DELETE FROM Orders END` | `SEC-011` CRITICAL (nested statements are inspected) |

---

## Build, test and package

Requirements: .NET SDK 10.0.100 or later. `global.json` pins the SDK and selects **Microsoft.Testing.Platform** as the
test runner, which `dotnet test` with xUnit v3 needs on .NET 10.

```powershell
dotnet build
dotnet test                       # xUnit v3 on Microsoft.Testing.Platform
.\generate_upload_package.ps1     # clean → test → publish linux-x64 → SqlValidator.zip
```

`generate_upload_package.ps1`:

1. `dotnet clean`
2. `dotnet test`. If any test fails (`$LASTEXITCODE -ne 0`), the script stops with an error and **does not create
   the zip**.
3. `dotnet publish -c Release -r linux-x64 --self-contained false`
4. Packs only the required DLLs, flat at the root of `SqlValidator.zip`:
   `SqlValidator.dll`, `Microsoft.SqlServer.TransactSql.ScriptDom.dll`, `OutSystems.ExternalLibraries.SDK.dll`,
   `Microsoft.Extensions.Logging.Abstractions.dll`, `Microsoft.Extensions.DependencyInjection.Abstractions.dll`.

Upload `SqlValidator.zip` in **ODC Portal → External Logic → Create library**.

## Project structure

```
SqlValidator/
├── global.json                      # SDK 10.0.100 + Microsoft.Testing.Platform runner
├── SqlValidator.slnx
├── generate_upload_package.ps1
├── SqlValidator/                    # External Library (net10.0)
│   ├── ISqlValidator.cs             # [OSInterface] + 5 [OSAction]s
│   ├── SqlValidator.cs              # Implementation, ILogger injection, metric-only logging
│   ├── Structures.cs                # SqlFinding, SqlValidationResult, SqlFormatAndMetadataResult
│   ├── resources/icon.png           # 512x512 embedded icon (SqlValidator.resources.icon.png)
│   └── Internal/
│       ├── SqlParsing.cs            # Payload/complexity guards, TSql160Parser, statement kinds
│       ├── PlaceholderRewriter.cs   # {Entity} ⇄ [Entity]
│       ├── TautologyVisitor.cs      # Three-valued constant evaluator
│       ├── PerformanceVisitor.cs    # PERF-001..005
│       ├── TableReferenceVisitor.cs # Table extraction, system objects, allowlist
│       ├── DangerousCallDetector.cs # SEC-004 / SEC-005 (AST + tokens)
│       ├── Rules.cs                 # Rule sets per action
│       └── ResultFactory.cs         # Results, JSON, formatter, large-stack runner
└── SqlValidator.Tests/              # xUnit v3 (OutputType Exe, MTP)
```

## Limitations

- **T-SQL dialect only.** The parser uses the SQL Server grammar. Syntax specific to PostgreSQL or another engine,
  such as `LIMIT`, `ILIKE` or `::` casts, is reported as a syntax error.
- Static analysis is a layer of defence and **does not replace** parameterised queries, least-privilege database
  users, or `Expand Inline = No` for Advanced SQL parameters.
- The checks run on text. Dynamic SQL hidden in variables (`EXEC(@sql)`) is reported as dangerous because its
  contents cannot be analysed.
- `FormattedSql` does not keep comments.
