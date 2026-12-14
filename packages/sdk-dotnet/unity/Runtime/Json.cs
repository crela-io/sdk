using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace Crela.License
{
    /// <summary>Zahl aus dem JSON, als Text aufbewahrt; ausgewertet wird sie erst bei Bedarf.</summary>
    internal sealed class JsonNumber
    {
        internal readonly string Text;

        internal JsonNumber(string text)
        {
            Text = text;
        }
    }

    /// <summary>
    /// Kleiner strenger JSON-Leser (RFC 8259) für die Nutzlast des Lizenz-Tokens, damit die
    /// Bibliothek ohne Abhängigkeit auskommt. Objekte werden zu Dictionary&lt;string, object&gt;,
    /// Arrays zu List&lt;object&gt;, Zeichenketten zu string, Zahlen zu JsonNumber, true/false zu
    /// bool und null zu null. Bei doppelten Schlüsseln gilt wie bei JSON.parse der letzte.
    /// </summary>
    internal sealed class Json
    {
        private readonly string _s;
        private int _i;

        private Json(string s)
        {
            _s = s;
        }

        /// <summary>Wirft FormatException bei jedem Verstoß gegen die JSON-Grammatik.</summary>
        internal static object Parse(string text)
        {
            var parser = new Json(text);
            object value = parser.Value();
            parser.SkipWhitespace();
            if (parser._i != text.Length) throw Error();
            return value;
        }

        /// <summary>
        /// Nicht negative ganze Zahl wie in der Node-Referenz (Number.isSafeInteger und &gt;= 0):
        /// 1e3 und 1.0 zählen, 2.5, -1 und Werte über 2^53 - 1 nicht.
        /// </summary>
        internal static bool TryNonNegativeInteger(object value, out long result)
        {
            result = 0;
            var number = value as JsonNumber;
            double d;
            if (number == null || !double.TryParse(number.Text, NumberStyles.Float, CultureInfo.InvariantCulture, out d)) return false;
            if (!(d >= 0 && d <= 9007199254740991d && Math.Floor(d) == d)) return false;
            result = (long)d;
            return true;
        }

        private static FormatException Error() => new FormatException("invalid JSON");

        private void SkipWhitespace()
        {
            while (_i < _s.Length && (_s[_i] == ' ' || _s[_i] == '\t' || _s[_i] == '\n' || _s[_i] == '\r')) _i++;
        }

        /// <summary>Nächstes Zeichen oder -1 am Ende.</summary>
        private int Peek() => _i < _s.Length ? _s[_i] : -1;

        private void Expect(char c)
        {
            if (Peek() != c) throw Error();
            _i++;
        }

        private object Value()
        {
            SkipWhitespace();
            int c = Peek();
            if (c == '{') return Object();
            if (c == '[') return Array();
            if (c == '"') return String();
            if (c == '-' || (c >= '0' && c <= '9')) return Number();
            if (Literal("true")) return true;
            if (Literal("false")) return false;
            if (Literal("null")) return null;
            throw Error();
        }

        private bool Literal(string word)
        {
            if (string.CompareOrdinal(_s, _i, word, 0, word.Length) != 0) return false;
            _i += word.Length;
            return true;
        }

        private Dictionary<string, object> Object()
        {
            var result = new Dictionary<string, object>(StringComparer.Ordinal);
            Expect('{');
            SkipWhitespace();
            if (Peek() == '}')
            {
                _i++;
                return result;
            }
            while (true)
            {
                SkipWhitespace();
                string key = String();
                SkipWhitespace();
                Expect(':');
                result[key] = Value();
                SkipWhitespace();
                if (Peek() == ',')
                {
                    _i++;
                    continue;
                }
                Expect('}');
                return result;
            }
        }

        private List<object> Array()
        {
            var result = new List<object>();
            Expect('[');
            SkipWhitespace();
            if (Peek() == ']')
            {
                _i++;
                return result;
            }
            while (true)
            {
                result.Add(Value());
                SkipWhitespace();
                if (Peek() == ',')
                {
                    _i++;
                    continue;
                }
                Expect(']');
                return result;
            }
        }

        private string String()
        {
            Expect('"');
            var sb = new StringBuilder();
            while (true)
            {
                if (_i >= _s.Length) throw Error();
                char c = _s[_i++];
                if (c == '"') return sb.ToString();
                if (c < 0x20) throw Error();
                if (c != '\\')
                {
                    sb.Append(c);
                    continue;
                }
                if (_i >= _s.Length) throw Error();
                char e = _s[_i++];
                switch (e)
                {
                    case '"': sb.Append('"'); break;
                    case '\\': sb.Append('\\'); break;
                    case '/': sb.Append('/'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'u':
                        int code;
                        if (_i + 4 > _s.Length || !int.TryParse(_s.Substring(_i, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out code)) throw Error();
                        sb.Append((char)code);
                        _i += 4;
                        break;
                    default: throw Error();
                }
            }
        }

        private JsonNumber Number()
        {
            int start = _i;
            if (Peek() == '-') _i++;
            if (Peek() == '0') _i++;
            else if (!Digits()) throw Error();
            if (Peek() == '.')
            {
                _i++;
                if (!Digits()) throw Error();
            }
            if (Peek() == 'e' || Peek() == 'E')
            {
                _i++;
                if (Peek() == '+' || Peek() == '-') _i++;
                if (!Digits()) throw Error();
            }
            return new JsonNumber(_s.Substring(start, _i - start));
        }

        private bool Digits()
        {
            int start = _i;
            while (Peek() >= '0' && Peek() <= '9') _i++;
            return _i > start;
        }
    }
}
