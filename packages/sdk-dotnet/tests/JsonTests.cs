using System;
using System.Collections.Generic;
using Xunit;

namespace Crela.License.Tests
{
    public class JsonTests
    {
        [Fact]
        public void LiestEinObjektMitAllenWertarten()
        {
            var o = (Dictionary<string, object>)Json.Parse(" {\"s\":\"a\\\"b\\\\c\\/d\\b\\f\\n\\r\\t\\u00e4\\ud83d\\ude00\", \"n\": -1.5e2, \"t\": true, \"f\": false, \"z\": null, \"a\": [1, [], {}], \"o\": {\"x\": \"y\"}} ");
            Assert.Equal("a\"b\\c/d\b\f\n\r\t\u00e4\U0001F600", o["s"]);
            Assert.IsType<JsonNumber>(o["n"]);
            Assert.Equal(true, o["t"]);
            Assert.Equal(false, o["f"]);
            Assert.Null(o["z"]);
            var a = (List<object>)o["a"];
            Assert.Equal(3, a.Count);
            Assert.Empty((List<object>)a[1]);
            Assert.Empty((Dictionary<string, object>)a[2]);
            Assert.Equal("y", ((Dictionary<string, object>)o["o"])["x"]);
        }

        [Fact]
        public void DoppelterSchlüsselNimmtDenLetztenWertWieJsonParse()
        {
            var o = (Dictionary<string, object>)Json.Parse("{\"a\":\"1\",\"a\":\"2\"}");
            Assert.Equal("2", o["a"]);
        }

        [Theory]
        [InlineData("")]
        [InlineData("not json")]
        [InlineData("{")]
        [InlineData("{\"a\":1,}")]
        [InlineData("[1,]")]
        [InlineData("{\"a\" 1}")]
        [InlineData("{a:1}")]
        [InlineData("{\"a\":1} x")]
        [InlineData("{\"a\":01}")]
        [InlineData("{\"a\":1.}")]
        [InlineData("{\"a\":.5}")]
        [InlineData("{\"a\":1e}")]
        [InlineData("{\"a\":+1}")]
        [InlineData("{\"a\":-}")]
        [InlineData("{\"a\":\"\\x\"}")]
        [InlineData("{\"a\":\"\\u12g4\"}")]
        [InlineData("{\"a\":\"tab\tin string\"}")]
        [InlineData("{\"a\":\"offen}")]
        [InlineData("{\"a\":tru}")]
        [InlineData("{\"a\":nul}")]
        [InlineData("\ufeff{}")]
        public void LehntUngültigesJsonAb(string input)
        {
            Assert.Throws<FormatException>(() => Json.Parse(input));
        }

        [Theory]
        [InlineData("0", 0L)]
        [InlineData("-0", 0L)]
        [InlineData("4102444800", 4102444800L)]
        [InlineData("1e3", 1000L)]
        [InlineData("1.0", 1L)]
        [InlineData("25E-1", null)]
        [InlineData("4102444800.5", null)]
        [InlineData("-1", null)]
        [InlineData("9007199254740991", 9007199254740991L)]
        [InlineData("9007199254740993", null)]
        [InlineData("1e400", null)]
        public void GanzeZahlenWieNumberIsSafeInteger(string number, long? expected)
        {
            var o = (Dictionary<string, object>)Json.Parse("{\"n\":" + number + "}");
            bool ok = Json.TryNonNegativeInteger(o["n"], out long value);
            Assert.Equal(expected.HasValue, ok);
            if (expected.HasValue) Assert.Equal(expected.Value, value);
        }

        [Fact]
        public void NurZahlenSindGanzeZahlen()
        {
            Assert.False(Json.TryNonNegativeInteger("1", out _));
            Assert.False(Json.TryNonNegativeInteger(null, out _));
            Assert.False(Json.TryNonNegativeInteger(true, out _));
        }
    }
}
