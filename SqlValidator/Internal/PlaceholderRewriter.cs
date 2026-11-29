using System.Text;

namespace SqlValidation.Internal;

/// <summary>
/// OutSystems Advanced SQL references entities as <c>{Entity}</c>, which is not valid T-SQL.
/// Before parsing, every <c>{Identifier}</c> outside literals/comments is rewritten in place to
/// <c>[Identifier]</c> (same length, so line/column positions are preserved). The formatter
/// restores the braces afterwards.
/// </summary>
internal static class PlaceholderRewriter
{
    public static string ToBrackets(string sql, out IReadOnlySet<string> names)
    {
        var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        StringBuilder? sb = null;
        var i = 0;
        while (i < sql.Length)
        {
            var skipEnd = SkipNonCode(sql, i);
            if (skipEnd > i)
            {
                i = skipEnd;
                continue;
            }

            if (sql[i] == '{' && i + 1 < sql.Length && IsIdentStart(sql[i + 1]))
            {
                var j = i + 2;
                while (j < sql.Length && IsIdentPart(sql[j]))
                {
                    j++;
                }

                if (j < sql.Length && sql[j] == '}')
                {
                    sb ??= new StringBuilder(sql);
                    sb[i] = '[';
                    sb[j] = ']';
                    found.Add(sql.Substring(i + 1, j - i - 1));
                    i = j + 1;
                    continue;
                }
            }

            i++;
        }

        names = found;
        return sb?.ToString() ?? sql;
    }

    /// <summary>Rewrites <c>[Name]</c> back to <c>{Name}</c> for names that were placeholders.</summary>
    public static string RestoreBraces(string sql, IReadOnlySet<string> names)
    {
        if (names.Count == 0)
        {
            return sql;
        }

        var sb = new StringBuilder(sql);
        var i = 0;
        while (i < sql.Length)
        {
            if (sql[i] == '[')
            {
                var end = SkipBracketIdentifier(sql, i);
                var closing = end - 1;
                if (closing > i + 1 && sql[closing] == ']' && names.Contains(sql.Substring(i + 1, closing - i - 1)))
                {
                    sb[i] = '{';
                    sb[closing] = '}';
                }

                i = end;
                continue;
            }

            var skipEnd = SkipNonCode(sql, i);
            i = skipEnd > i ? skipEnd : i + 1;
        }

        return sb.ToString();
    }

    /// <summary>
    /// If position <paramref name="i"/> starts a string literal, quoted identifier or comment,
    /// returns the index just after it; otherwise returns <paramref name="i"/>.
    /// </summary>
    private static int SkipNonCode(string s, int i)
    {
        var c = s[i];
        if (c == '\'' || c == '"')
        {
            var j = i + 1;
            while (j < s.Length)
            {
                if (s[j] == c)
                {
                    if (j + 1 < s.Length && s[j + 1] == c)
                    {
                        j += 2; // escaped quote
                        continue;
                    }

                    return j + 1;
                }

                j++;
            }

            return s.Length;
        }

        if (c == '[')
        {
            return SkipBracketIdentifier(s, i);
        }

        if (c == '-' && i + 1 < s.Length && s[i + 1] == '-')
        {
            var nl = s.IndexOf('\n', i);
            return nl < 0 ? s.Length : nl + 1;
        }

        if (c == '/' && i + 1 < s.Length && s[i + 1] == '*')
        {
            // T-SQL block comments nest.
            var depth = 0;
            var j = i;
            while (j < s.Length)
            {
                if (j + 1 < s.Length && s[j] == '/' && s[j + 1] == '*')
                {
                    depth++;
                    j += 2;
                }
                else if (j + 1 < s.Length && s[j] == '*' && s[j + 1] == '/')
                {
                    depth--;
                    j += 2;
                    if (depth == 0)
                    {
                        return j;
                    }
                }
                else
                {
                    j++;
                }
            }

            return s.Length;
        }

        return i;
    }

    private static int SkipBracketIdentifier(string s, int i)
    {
        var j = i + 1;
        while (j < s.Length)
        {
            if (s[j] == ']')
            {
                if (j + 1 < s.Length && s[j + 1] == ']')
                {
                    j += 2;
                    continue;
                }

                return j + 1;
            }

            j++;
        }

        return s.Length;
    }

    private static bool IsIdentStart(char c) => char.IsLetter(c) || c == '_';

    private static bool IsIdentPart(char c) => char.IsLetterOrDigit(c) || c == '_';
}
