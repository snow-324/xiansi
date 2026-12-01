using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Playwright;

// 浏览器工作进程（运行在 MXC 容器里）。协议：stdin 每行一个 JSON 命令，stdout 每行一个 JSON 结果。
//   {"id":1,"cmd":"goto","url":"https://..."}      → {"id":1,"ok":true,"title":"...","status":200}
//   {"id":2,"cmd":"screenshot"}                    → {"id":2,"ok":true,"png_b64":"...","bytes":N}
//   {"id":3,"cmd":"eval","js":"document.title"}    → {"id":3,"ok":true,"value":...}
//   {"id":4,"cmd":"quit"}
// 如果 stdin 不可用（--script 模式），从命令行参数读取命令序列（base64 的 JSON 数组）。
var stdout = Console.Out;
void Send(JsonObject o) { stdout.WriteLine(o.ToJsonString()); stdout.Flush(); }
var sw = Stopwatch.StartNew();

IEnumerable<string> Commands()
{
    var i = Array.IndexOf(args, "--script");
    if (i >= 0)
    {
        foreach (var n in JsonNode.Parse(Convert.FromBase64String(args[i + 1]))!.AsArray()) yield return n!.ToJsonString();
        yield break;
    }
    string? line;
    while ((line = Console.In.ReadLine()) != null) yield return line;
}

Send(new JsonObject { ["event"] = "ready", ["pid"] = Environment.ProcessId, ["ms"] = sw.ElapsedMilliseconds });
// AppContainer 里 GetTempPath 被系统改写为 %LOCALAPPDATA%\Packages\<容器名>\AC\Temp，与 TEMP/TMP 无关；目录可能不存在
var tmp = Path.GetTempPath();
try { Directory.CreateDirectory(tmp); Send(new JsonObject { ["event"] = "tempdir", ["path"] = tmp }); }
catch (Exception e) { Send(new JsonObject { ["event"] = "tempdir-fail", ["path"] = tmp, ["error"] = e.Message }); }
IPlaywright? pw = null;
IBrowser? browser = null;
IPage? page = null;
try
{
    pw = await Playwright.CreateAsync();
    Send(new JsonObject { ["event"] = "driver-started", ["ms"] = sw.ElapsedMilliseconds });
    browser = await pw.Chromium.LaunchAsync(new BrowserTypeLaunchOptions
    {
        Headless = true,
        ChromiumSandbox = false,              // 已在 MXC 容器里，Chromium 自身沙箱在 AppContainer 里无法再嵌套
        // 不用系统代理（WinINet 注册表里的 127.0.0.1:7897 在容器里不可达）：显式直连。额外参数可由 XIANSI_BROWSER_ARGS（JSON 数组）追加
        Args = ["--proxy-server=direct://", "--disable-gpu", // 实测 --no-proxy-server 无效，仍走 WinINet 系统代理
            .. (Environment.GetEnvironmentVariable("XIANSI_BROWSER_ARGS") is { Length: > 0 } extra ? JsonSerializer.Deserialize<string[]>(extra)! : [])],
        Timeout = 30000,
    });
    Send(new JsonObject { ["event"] = "browser-launched", ["version"] = browser.Version, ["ms"] = sw.ElapsedMilliseconds });
    var ctx = await browser.NewContextAsync(new BrowserNewContextOptions { ViewportSize = new ViewportSize { Width = 1280, Height = 800 } });
    page = await ctx.NewPageAsync();

    foreach (var line in Commands())
    {
        JsonObject cmd;
        try { cmd = JsonNode.Parse(line)!.AsObject(); } catch { continue; }
        var id = cmd["id"]?.GetValue<int>() ?? 0;
        var r = new JsonObject { ["id"] = id };
        var t0 = sw.ElapsedMilliseconds;
        try
        {
            switch (cmd["cmd"]?.GetValue<string>())
            {
                case "goto":
                    var resp = await page.GotoAsync(cmd["url"]!.GetValue<string>(), new PageGotoOptions { Timeout = 20000, WaitUntil = WaitUntilState.DOMContentLoaded });
                    r["status"] = resp?.Status;
                    r["title"] = await page.TitleAsync();
                    break;
                case "screenshot":
                    var png = await page.ScreenshotAsync(new PageScreenshotOptions { Type = ScreenshotType.Png });
                    r["bytes"] = png.Length;
                    r["png_b64"] = Convert.ToBase64String(png);
                    break;
                case "eval":
                    r["value"] = JsonSerializer.SerializeToNode(await page.EvaluateAsync<JsonElement>(cmd["js"]!.GetValue<string>()));
                    break;
                case "quit":
                    Send(new JsonObject { ["id"] = id, ["ok"] = true, ["bye"] = true });
                    goto done;
            }
            r["ok"] = true;
        }
        catch (Exception e) { r["ok"] = false; r["error"] = e.GetType().Name + ": " + e.Message.Split('\n')[0]; }
        r["ms"] = sw.ElapsedMilliseconds - t0;
        Send(r);
    }
done:;
}
catch (Exception e)
{
    Send(new JsonObject { ["event"] = "fatal", ["error"] = e.ToString(), ["ms"] = sw.ElapsedMilliseconds });
}
finally
{
    if (browser != null) await browser.CloseAsync();
    pw?.Dispose();
}
