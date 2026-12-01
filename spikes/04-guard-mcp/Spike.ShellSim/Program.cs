using System.Net.Http.Json;
using System.Text.Json.Nodes;

// 模拟 Shell：用令牌调审批 API，确认 Core 申请的删除卡片；最后让 Guard 退出。
Console.OutputEncoding = System.Text.Encoding.UTF8;
var token = File.ReadAllText(@"D:\Xiansi\_spike\04-guard\approval.token");
using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { BaseAddress = new Uri("http://127.0.0.1:47821") };
http.DefaultRequestHeaders.Add("X-Xiansi-Token", token);
var list = await http.GetAsync("/api/cards");
var cards = await list.Content.ReadFromJsonAsync<JsonArray>();
Console.WriteLine($"[shell] GET /api/cards -> {(int)list.StatusCode} {cards?.ToJsonString()}");
int code = list.IsSuccessStatusCode ? 0 : 1;
foreach (var c in cards ?? [])
{
    var r = await http.PostAsync($"/api/cards/{c!["id"]}/confirm", null);
    Console.WriteLine($"[shell] confirm {c["id"]} -> {(int)r.StatusCode} {await r.Content.ReadAsStringAsync()}");
    if (!r.IsSuccessStatusCode) code = 1;
}
await http.PostAsync("/api/shutdown", null);
Console.WriteLine(code == 0 ? "[shell] PASS 审批通道对 Shell 可用" : "[shell] FAIL");
return code;
