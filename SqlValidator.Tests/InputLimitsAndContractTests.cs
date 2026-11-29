using System.Reflection;
using System.Text;
using System.Text.Json;
using OutSystems.ExternalLibraries.SDK;

namespace SqlValidation.Tests;

public class InputLimitsAndContractTests
{
    private const string PayloadError = "SQL query is empty or exceeds the 4.5 MB payload safety limit.";

    private readonly SqlValidator _sut = new();

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   \r\n\t ")]
    public void EmptyOrNull_ReturnsPayloadError_WithoutThrowing(string? sql)
    {
        var r = _sut.ValidateReadOnlyQuery(sql!);

        Assert.False(r.IsValid);
        Assert.False(r.IsSafe);
        Assert.Equal(PayloadError, r.ErrorMessage);
    }

    [Fact]
    public void PayloadAbove45MB_IsRejectedByAllActions()
    {
        var sb = new StringBuilder("SELECT TOP 1 Id FROM Orders WHERE Name = '");
        sb.Append('x', 4_718_592);
        sb.Append('\'');
        var sql = sb.ToString();

        SqlValidationResult[] results =
        [
            _sut.ValidateReadOnlyQuery(sql),
            _sut.InspectSqlSecurity(sql),
            _sut.ValidateDmlSafety(sql),
            _sut.AnalyzeQueryPerformance(sql),
        ];
        var format = _sut.FormatAndExtractTables(sql);

        Assert.All(results, r =>
        {
            Assert.False(r.IsValid);
            Assert.False(r.IsSafe);
            Assert.Equal(PayloadError, r.ErrorMessage);
            Assert.Equal("SYS-001", Assert.Single(r.Findings).RuleCode);
        });
        Assert.False(format.IsSuccess);
        Assert.Equal(PayloadError, format.ErrorMessage);
    }

    [Fact]
    public void MultiByteCharacters_AreMeasuredInUtf8Bytes()
    {
        // 1.6 M chars * 3 bytes (UTF-8) = 4.8 MB > 4.5 MB even though the char count is far below the limit.
        var sql = "SELECT N'" + new string('€', 1_600_000) + "'";

        Assert.Equal(PayloadError, _sut.ValidateReadOnlyQuery(sql).ErrorMessage);
    }

    [Theory]
    [InlineData("SELECT * FORM Orders")]
    [InlineData("SELECT Id FROM Orders WHERE (Id = 1")]
    [InlineData("UPDATE SET X = 1")]
    public void SyntaxErrors_AreReportedByEveryAction_WithLineAndColumn(string sql)
    {
        SqlValidationResult[] results =
        [
            _sut.ValidateReadOnlyQuery(sql),
            _sut.InspectSqlSecurity(sql),
            _sut.ValidateDmlSafety(sql),
            _sut.AnalyzeQueryPerformance(sql),
        ];

        Assert.All(results, r =>
        {
            Assert.False(r.IsValid);
            Assert.False(r.IsSafe);
            Assert.Equal(100, r.RiskScore);
            Assert.Matches(@"^Syntax error at line \d+, column \d+: ", r.ErrorMessage);
            var syn = r.Get("SYN-001");
            Assert.True(syn.Line > 0 && syn.Column > 0);
        });
    }

    [Fact]
    public void ExcessiveNesting_IsRejected_WithoutCrashing()
    {
        var sql = "SELECT " + new string('(', 1000) + "1" + new string(')', 1000);

        var r = _sut.ValidateReadOnlyQuery(sql);

        Assert.False(r.IsValid);
        Assert.True(r.Has("SYS-002"));
    }

    [Fact]
    public void LongOrChainWithinLimits_IsAnalysedWithoutStackOverflow()
    {
        var sb = new StringBuilder("SELECT TOP 1 Id FROM Orders WHERE Id = 0");
        for (var i = 1; i < 25_000; i++)
        {
            sb.Append(" OR Id = ").Append(i);
        }

        var r = _sut.InspectSqlSecurity(sb.ToString());

        Assert.True(r.IsValid, r.Describe());
        Assert.True(r.IsSafe, r.Describe());
    }

    public static TheoryData<string> WorstCaseShapes()
    {
        var orChain = new StringBuilder("SELECT TOP 1 Id FROM Orders WHERE Id = 0");
        for (var i = 1; i < 50_000; i++)
        {
            orChain.Append(" OR Id = ").Append(i);
        }

        var nestedCase = new StringBuilder("SELECT TOP 1 ");
        for (var i = 0; i < 4_999; i++)
        {
            nestedCase.Append("CASE WHEN Id = ").Append(i).Append(" THEN ").Append(i).Append(" ELSE ");
        }

        nestedCase.Append('0').Append(string.Concat(Enumerable.Repeat(" END", 4_999))).Append(" FROM Orders");

        var deepParens = "SELECT TOP 1 Id FROM Orders WHERE " + new string('(', 200) + "Id = 1" + new string(')', 200);
        return [orChain.ToString(), nestedCase.ToString(), deepParens];
    }

    [Theory]
    [MemberData(nameof(WorstCaseShapes))]
    public void WorstCaseShapesAtTheLimits_CompleteInEveryAction(string sql)
    {
        SqlValidationResult[] results =
        [
            _sut.ValidateReadOnlyQuery(sql),
            _sut.InspectSqlSecurity(sql),
            _sut.ValidateDmlSafety(sql),
            _sut.AnalyzeQueryPerformance(sql),
        ];
        var format = _sut.FormatAndExtractTables(sql);

        Assert.All(results, r => Assert.True(r.IsValid, r.Describe()));
        Assert.True(format.IsSuccess, format.ErrorMessage);
    }

    [Fact]
    public void JsonOutput_MirrorsTheResult()
    {
        var r = _sut.InspectSqlSecurity("SELECT * FROM Users WHERE Name = '' OR 1=1");

        using var doc = JsonDocument.Parse(r.JsonOutput);
        var root = doc.RootElement;
        Assert.Equal(r.IsSafe, root.GetProperty("isSafe").GetBoolean());
        Assert.Equal(r.RiskScore, root.GetProperty("riskScore").GetInt32());
        Assert.Equal(r.Findings.Count, root.GetProperty("findings").GetArrayLength());
        Assert.Equal("SEC-003", root.GetProperty("findings")[0].GetProperty("ruleCode").GetString());
    }

    [Fact]
    public void Logger_ReceivesMetricsOnly_NeverSqlTextOrLiterals()
    {
        var logger = new CapturingLogger();
        var sut = new SqlValidator(logger);
        const string secret = "S3cr3t-Pa55w0rd";

        sut.InspectSqlSecurity($"SELECT TOP 1 Id FROM Users WHERE Password = '{secret}' OR 1=1");
        sut.ValidateReadOnlyQuery($"SELEC Id FROM Users WHERE Password = '{secret}'");
        sut.FormatAndExtractTables($"SELECT Id FROM Users WHERE Password = '{secret}'");

        Assert.Equal(3, logger.Messages.Count);
        Assert.All(logger.Messages, m =>
        {
            Assert.DoesNotContain(secret, m);
            Assert.DoesNotContain("SELECT", m, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Users", m);
        });
        Assert.Contains(logger.Messages, m => m.Contains("syntaxError=True"));
    }

    [Fact]
    public void OSInterface_IsConfiguredAsRequired()
    {
        var attr = typeof(ISqlValidator).GetCustomAttribute<OSInterfaceAttribute>();

        Assert.NotNull(attr);
        Assert.Equal("SqlValidator", attr.Name);
        Assert.Equal("AST-based SQL security, injection prevention, DML safety, and performance analyzer for OutSystems ODC.", attr.Description);
        Assert.Equal("SqlValidator.resources.icon.png", attr.IconResourceName);
    }

    [Fact]
    public void EmbeddedIcon_Is512x512Png()
    {
        using var stream = typeof(ISqlValidator).Assembly.GetManifestResourceStream("SqlValidator.resources.icon.png");
        Assert.NotNull(stream);

        var header = new byte[24];
        stream.ReadExactly(header);
        Assert.Equal([0x89, (byte)'P', (byte)'N', (byte)'G'], header[..4]);
        var width = (header[16] << 24) | (header[17] << 16) | (header[18] << 8) | header[19];
        var height = (header[20] << 24) | (header[21] << 16) | (header[22] << 8) | header[23];
        Assert.Equal(512, width);
        Assert.Equal(512, height);
    }

    [Fact]
    public void PublicSignatures_UseOnlyOdcCompatibleTypes()
    {
        Type[] allowed = [typeof(string), typeof(int), typeof(bool), typeof(List<string>),
            typeof(SqlFinding), typeof(SqlValidationResult), typeof(SqlFormatAndMetadataResult)];

        var methods = typeof(ISqlValidator).GetMethods();

        Assert.Equal(5, methods.Length);
        Assert.All(methods, m =>
        {
            Assert.Contains(m.ReturnType, allowed);
            Assert.All(m.GetParameters(), p => Assert.Contains(p.ParameterType, allowed));
        });

        // Structure fields must also stay within ODC-compatible types (List<SqlFinding> is the only list of structures).
        var fieldTypes = new[] { typeof(SqlFinding), typeof(SqlValidationResult), typeof(SqlFormatAndMetadataResult) }
            .SelectMany(t => t.GetFields(BindingFlags.Public | BindingFlags.Instance))
            .Select(f => f.FieldType);
        Assert.All(fieldTypes, t => Assert.True(allowed.Contains(t) || t == typeof(List<SqlFinding>), t.Name));
        Assert.DoesNotContain(typeof(ISqlValidator).Assembly.GetExportedTypes(), t => t.Namespace?.Contains("ScriptDom") == true);
    }

    [Fact]
    public void ImplementationHasPublicParameterlessAndLoggerConstructors()
    {
        Assert.NotNull(typeof(SqlValidator).GetConstructor(Type.EmptyTypes));
        Assert.NotNull(typeof(SqlValidator).GetConstructor([typeof(Microsoft.Extensions.Logging.ILogger)]));
    }
}
