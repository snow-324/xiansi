using System.Diagnostics;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

// M0 spike：中文检索。比较 4 种做法的 Recall@5 与延迟：
//   A. FTS5 trigram（原方案，作对照）  B. CJK 两字切分 + FTS5 unicode61（单字查询走 LIKE）
//   C. bge-m3 向量（Ollama + sqlite-vec） D. 混合：B 与 C 做 RRF 融合
Console.OutputEncoding = Encoding.UTF8;
var root = @"D:\ai work\闲思\spikes\06-cjk-search";
var ds = JsonNode.Parse(File.ReadAllText(Path.Combine(root, "dataset.json")))!;
var docs = ds["docs"]!.AsObject().Select(kv => (id: kv.Key, text: kv.Value!.GetValue<string>())).ToList();
var queries = ds["queries"]!.AsArray().Select(q => (id: q!["id"]!.GetValue<string>(), kind: q["kind"]!.GetValue<string>(), q: q["q"]!.GetValue<string>(),
    rel: q["rel"]!.AsArray().Select(x => x!.GetValue<string>()).ToHashSet())).ToList();
const int K = 5;
var dbPath = @"D:\Xiansi\_spike\06-cjk\mem.db";
Directory.CreateDirectory(Path.GetDirectoryName(dbPath)!);
if (File.Exists(dbPath)) File.Delete(dbPath);

using var db = new SqliteConnection($"Data Source={dbPath}");
db.Open();
db.EnableExtensions(true);
db.LoadExtension("vec0");
Exec("PRAGMA journal_mode=WAL;");
Console.WriteLine("sqlite " + Scalar("select sqlite_version()") + ", vec " + Scalar("select vec_version()"));

Exec("CREATE TABLE mem(id TEXT PRIMARY KEY, text TEXT);");
Exec("CREATE VIRTUAL TABLE fts_tri USING fts5(id UNINDEXED, text, tokenize='trigram');");
Exec("CREATE VIRTUAL TABLE fts_bi USING fts5(id UNINDEXED, toks, tokenize='unicode61 remove_diacritics 2');");
Exec("CREATE VIRTUAL TABLE vec USING vec0(rid INTEGER PRIMARY KEY, emb float[1024] distance_metric=cosine);");

// ---- 嵌入（本机 Ollama bge-m3） ----
using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { BaseAddress = new Uri("http://127.0.0.1:11434") };
async Task<float[][]> Embed(IEnumerable<string> texts)
{
    var r = await http.PostAsJsonAsync("/api/embed", new { model = "bge-m3", input = texts.ToArray() });
    r.EnsureSuccessStatusCode();
    var j = JsonNode.Parse(await r.Content.ReadAsStringAsync())!;
    return j["embeddings"]!.AsArray().Select(e => e!.AsArray().Select(x => x!.GetValue<float>()).ToArray()).ToArray();
}

var swIdx = Stopwatch.StartNew();
var embs = await Embed(docs.Select(d => d.text));
var embedDocsMs = swIdx.ElapsedMilliseconds;
using (var tx = db.BeginTransaction())
{
    for (int i = 0; i < docs.Count; i++)
    {
        Exec("INSERT INTO mem VALUES($id,$t)", ("$id", docs[i].id), ("$t", docs[i].text));
        Exec("INSERT INTO fts_tri VALUES($id,$t)", ("$id", docs[i].id), ("$t", docs[i].text));
        Exec("INSERT INTO fts_bi VALUES($id,$t)", ("$id", docs[i].id), ("$t", string.Join(' ', Cjk.Tokens(docs[i].text))));
        Exec("INSERT INTO vec(rid, emb) VALUES($r,$e)", ("$r", (long)(i + 1)), ("$e", JsonSerializer.Serialize(embs[i])));
    }
    tx.Commit();
}
Console.WriteLine($"索引 {docs.Count} 条：嵌入 {embedDocsMs} ms（批量），总计 {swIdx.ElapsedMilliseconds} ms；示例两字切分：{string.Join(' ', Cjk.Tokens(docs[3].text))}");

// ---- 检索方法 ----
List<string> Tri(string q)
{
    // trigram：直接查短语
    return Query("SELECT id FROM fts_tri WHERE fts_tri MATCH $q ORDER BY rank LIMIT 10", ("$q", "\"" + q.Replace("\"", "") + "\""));
}
List<string> Bi(string q)
{
    var toks = Cjk.Tokens(q).Distinct().ToList();
    var single = toks.Where(t => t.Length == 1 && Cjk.IsCjk(t[0])).ToList();
    var multi = toks.Except(single).ToList();
    var res = new List<string>();
    if (multi.Count > 0)
        res = Query("SELECT id FROM fts_bi WHERE fts_bi MATCH $q ORDER BY rank LIMIT 10", ("$q", string.Join(" OR ", multi.Select(t => "\"" + t.Replace("\"", "") + "\""))));
    foreach (var s in single) // 单字：LIKE 兜底
        foreach (var id in Query("SELECT id FROM mem WHERE text LIKE $p LIMIT 10", ("$p", "%" + s + "%"))) if (!res.Contains(id)) res.Add(id);
    return res;
}
List<string> Vec(float[] e) =>
    Query("SELECT m.id FROM vec v JOIN mem m ON m.rowid = v.rid WHERE v.emb MATCH $e AND k = 10 ORDER BY v.distance", ("$e", JsonSerializer.Serialize(e)));
static List<string> Rrf(params List<string>[] lists) => WRrf(lists.Select(l => (l, 1.0)).ToArray());
static List<string> WRrf(params (List<string> l, double w)[] lists)
{
    var s = new Dictionary<string, double>();
    foreach (var (l, w) in lists) for (int i = 0; i < l.Count; i++) s[l[i]] = s.GetValueOrDefault(l[i]) + w / (60 + i + 1);
    return s.OrderByDescending(kv => kv.Value).Select(kv => kv.Key).ToList();
}
double Recall(List<string> got, HashSet<string> rel) => got.Take(K).Count(rel.Contains) / (double)Math.Min(rel.Count, K);

// 预热，并测热态批量嵌入吞吐
Tri("桌面"); Bi("桌面"); await Embed(["预热"]);
var swWarm = Stopwatch.StartNew(); await Embed(docs.Select(d => d.text)); var warmBatchMs = swWarm.ElapsedMilliseconds;
Console.WriteLine($"热态批量嵌入 {docs.Count} 条：{warmBatchMs} ms（首次 {embedDocsMs} ms 含 Ollama 加载模型）");

var rows = new List<object>();
var lat = new Dictionary<string, List<double>> { ["tri"] = new(), ["bi"] = new(), ["embed"] = new(), ["vec"] = new(), ["hybrid"] = new() };
var sb = new StringBuilder();
sb.AppendLine("| 查询 | 类型 | trigram | 两字切分 | 向量 | 混合 RRF | 加权混合（向量 1.0 / 字面 0.5） |");
sb.AppendLine("|---|---|---|---|---|---|---|");
var byKind = new Dictionary<string, List<double[]>>();
foreach (var q in queries)
{
    var t0 = Stopwatch.GetTimestamp();
    var a = Tri(q.q); var tA = Stopwatch.GetElapsedTime(t0).TotalMilliseconds;
    t0 = Stopwatch.GetTimestamp();
    var b = Bi(q.q); var tB = Stopwatch.GetElapsedTime(t0).TotalMilliseconds;
    t0 = Stopwatch.GetTimestamp();
    var e = (await Embed([q.q]))[0]; var tE = Stopwatch.GetElapsedTime(t0).TotalMilliseconds;
    t0 = Stopwatch.GetTimestamp();
    var c = Vec(e); var tC = Stopwatch.GetElapsedTime(t0).TotalMilliseconds;
    t0 = Stopwatch.GetTimestamp();
    var w = WRrf((b, 0.5), (c, 1.0));
    var d = Rrf(b, c); var tD = Stopwatch.GetElapsedTime(t0).TotalMilliseconds + tB + tE + tC;
    lat["tri"].Add(tA); lat["bi"].Add(tB); lat["embed"].Add(tE); lat["vec"].Add(tC); lat["hybrid"].Add(tD);
    var r = new[] { Recall(a, q.rel), Recall(b, q.rel), Recall(c, q.rel), Recall(d, q.rel), Recall(w, q.rel) };
    (byKind.TryGetValue(q.kind, out var l) ? l : byKind[q.kind] = new()).Add(r);
    sb.AppendLine($"| {q.q} | {q.kind} | {r[0]:P0} | {r[1]:P0} | {r[2]:P0} | {r[3]:P0} | {r[4]:P0} |");
    rows.Add(new { q.id, q.q, q.kind, rel = q.rel, tri = a.Take(K), bi = b.Take(K), vec = c.Take(K), hybrid = d.Take(K), recall = r });
}
var all = byKind.Values.SelectMany(x => x).ToList();
sb.AppendLine($"| **全部 {all.Count} 条** | | **{all.Average(x => x[0]):P1}** | **{all.Average(x => x[1]):P1}** | **{all.Average(x => x[2]):P1}** | **{all.Average(x => x[3]):P1}** | **{all.Average(x => x[4]):P1}** |");
foreach (var (k, v) in byKind)
    sb.AppendLine($"| 小计：{k}（{v.Count}） | | {v.Average(x => x[0]):P0} | {v.Average(x => x[1]):P0} | {v.Average(x => x[2]):P0} | {v.Average(x => x[3]):P0} | {v.Average(x => x[4]):P0} |");
sb.AppendLine();
sb.AppendLine($"索引：50 条首次嵌入 {embedDocsMs} ms（含模型加载），热态批量 {warmBatchMs} ms。");
sb.AppendLine("延迟（毫秒，单条查询，热缓存）：");
foreach (var (k, v) in lat)
{
    var s = v.OrderBy(x => x).ToList();
    sb.AppendLine($"- {k}: 平均 {s.Average():F2}，P50 {s[s.Count / 2]:F2}，最大 {s[^1]:F2}");
}
Console.WriteLine(sb);
File.WriteAllText(Path.Combine(root, "results", "recall.md"), $"# 中文检索实测（Recall@{K}）\n\n" + sb);
File.WriteAllText(Path.Combine(root, "results", "detail.json"), JsonSerializer.Serialize(rows, new JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }));

void Exec(string sql, params (string, object)[] ps) { using var c = db.CreateCommand(); c.CommandText = sql; foreach (var (k, v) in ps) c.Parameters.AddWithValue(k, v); c.ExecuteNonQuery(); }
object? Scalar(string sql) { using var c = db.CreateCommand(); c.CommandText = sql; return c.ExecuteScalar(); }
List<string> Query(string sql, params (string, object)[] ps)
{
    using var c = db.CreateCommand(); c.CommandText = sql; foreach (var (k, v) in ps) c.Parameters.AddWithValue(k, v);
    var l = new List<string>(); using var r = c.ExecuteReader(); while (r.Read()) l.Add(r.GetString(0)); return l;
}

static class Cjk
{
    public static bool IsCjk(char c) => c is >= '\u4E00' and <= '\u9FFF' or >= '\u3400' and <= '\u4DBF' or >= '\uF900' and <= '\uFAFF'
        or >= '\u3040' and <= '\u30FF' or >= '\uAC00' and <= '\uD7AF';
    /// <summary>CJK 连续段切成重叠的两字组（单字段保留单字）；其他字母数字按词，小写。</summary>
    public static IEnumerable<string> Tokens(string s)
    {
        var buf = new StringBuilder();
        var word = new StringBuilder();
        IEnumerable<string> FlushCjk()
        {
            if (buf.Length == 1) yield return buf.ToString();
            for (int i = 0; i + 1 < buf.Length; i++) yield return buf.ToString(i, 2);
            buf.Clear();
        }
        foreach (var ch in s)
        {
            if (IsCjk(ch)) { if (word.Length > 0) { yield return word.ToString().ToLowerInvariant(); word.Clear(); } buf.Append(ch); }
            else
            {
                foreach (var t in FlushCjk()) yield return t;
                if (char.IsLetterOrDigit(ch)) word.Append(ch);
                else if (word.Length > 0) { yield return word.ToString().ToLowerInvariant(); word.Clear(); }
            }
        }
        foreach (var t in FlushCjk()) yield return t;
        if (word.Length > 0) yield return word.ToString().ToLowerInvariant();
    }
}
