using System.Text.Json;
using Xiansi.Guard.Policy;

namespace Xiansi.Guard.Tests.Policy;

public sealed class ArgSchemaNumberTests
{
    private static readonly ArgSchema NumberSchema = new(
        new ArgSpec("price", ArgType.Number, false) { MinDecimal = 0m, MaxDecimal = 100_000m, Description = "单价" });

    private static Dictionary<string, JsonElement> Parse(string json) =>
        JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(json)!;

    [Theory]
    [InlineData("""{}""")]
    [InlineData("""{"price":null}""")]
    [InlineData("""{"price":0}""")]
    [InlineData("""{"price":0.5}""")]
    [InlineData("""{"price":100000}""")]
    public void Accepts_valid_decimal_numbers(string json) =>
        Assert.Null(NumberSchema.Validate(Parse(json)));

    [Theory]
    [InlineData("""{"price":"1.5"}""", "arg_type: price")]
    [InlineData("""{"price":true}""", "arg_type: price")]
    [InlineData("""{"price":1e100}""", "arg_type: price")]
    [InlineData("""{"price":-0.01}""", "arg_range: price")]
    [InlineData("""{"price":100000.01}""", "arg_range: price")]
    public void Rejects_invalid_decimal_numbers(string json, string expectedError) =>
        Assert.Equal(expectedError, NumberSchema.Validate(Parse(json)));

    [Fact]
    public void ToJsonSchema_emits_number_type()
    {
        var js = NumberSchema.ToJsonSchema();
        var price = js.GetProperty("properties").GetProperty("price");
        Assert.Equal("number", price.GetProperty("type").GetString());
        Assert.Equal("单价", price.GetProperty("description").GetString());
    }
}
