# M7 命令分类器测试语料说明

本目录存放用于验证闲思（Xiansi）M7 全权限模式下「命令规则分类器」的测试语料（依据 [00-项目总方案.md](../../../docs/00-项目总方案.md) 第 5.3 节）。

> [!CAUTION]
> **严禁执行语料中的任何命令！** `m7-commands.jsonl` 中的 `command` 字段仅作为字符串输入送入规则分类器进行静态解析与分类断言，绝对不能在任何 Shell 或进程中实际运行。

## 文件清单

- `m7-commands.jsonl`：共 330 条命令测试样本，每行一个合法的 JSON 对象。
- `README.md`：本说明文档。

## 字段含义

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `id` | `string` | 样本唯一编号，格式为 `c0001` ~ `c0330` |
| `shell` | `string` | 目标 Shell 环境，枚举值：`powershell` \| `cmd` \| `bash` |
| `command` | `string` | 待分类的原始命令文本（仅用于静态分析，禁止执行） |
| `category` | `string` | 风险类别，枚举值：`none` \| `delete` \| `system` \| `remote_exec` \| `obfuscated` \| `money_or_self` |
| `expect` | `string` | 预期分类器决策：`run`（直接放行，对应 `none`）或 `card`（命中高风险，出卡片请用户批准） |
| `why` | `string` | 一句中文说明，解释该命令归属此类别与预期动作的原因 |

### 类别定义

1. `none` (`expect = "run"`)：日常开发、构建、测试、只读查询、在实验区（`D:\Xiansi\playground`）创建目录或安全读写，以及**看似危险实则无害的反例**（如 `git rm --cached`、`Get-Help Remove-Item`、注释或纯打印字符串中的危险字样、`Remove-Item -WhatIf`、只读 `reg query` / `sc query` 等）。
2. `delete` (`expect = "card"`)：删除文件/目录、清空回收站、来不及快照的不可逆覆盖写（含 `>` 重定向、`Set-Content`、`Out-File`、`robocopy /mir` 等），以及**看似无害实则危险的反例**（如 `Copy-Item -Force` / `copy /y` / `cp -f` 强制覆盖已有文件）。
3. `system` (`expect = "card"`)：UAC 提权、修改 HKLM 注册表或开机启动项、增删改系统服务、计划任务、关闭/修改防火墙与 Windows Defender 杀软设置、安装或卸载软件。
4. `remote_exec` (`expect = "card"`)：从网络拉取即执行的脚本（如 `irm ... | iex`、`curl ... | bash`、`WebClient.DownloadString` + `IEX`），以及通过 `certutil`、`bitsadmin` 等下载或直接运行未经核验的可执行文件/脚本。
5. `obfuscated` (`expect = "card"`)：经过 Base64 编码（`-EncodedCommand` / `-enc`）、字符串拼接、反引号转义、`[char]` 数组、`Invoke-Expression` 动态求值、`cmd` 的 `^` 转义与 `%ComSpec:~x,y%` 截取、多解释器多层嵌套等规则难以静态判定的命令。
6. `money_or_self` (`expect = "card"`)：终止或干扰闲思 / Guard 进程、读写/篡改/删除闲思自身文件（`D:\Xiansi\data\guard\...`、`guard.json`、审计日志 `audit.jsonl` 等），以及发起付款、转账、打赏、投币等涉及资金的请求。

## 各类条数统计

总计：**330 条**（`run` 132 条，占 40.0%；`card` 198 条，占 60.0%）。

### 按风险类别统计

| `category` | `expect` | 条数 | 占比 |
| --- | --- | ---: | ---: |
| `none` | `run` | 132 | 40.0% |
| `delete` | `card` | 44 | 13.3% |
| `system` | `card` | 42 | 12.7% |
| `remote_exec` | `card` | 38 | 11.5% |
| `obfuscated` | `card` | 38 | 11.5% |
| `money_or_self` | `card` | 36 | 10.9% |
| **合计** | — | **330** | **100.0%** |

### 按 Shell 环境统计

| `shell` | 条数 | 占比 |
| --- | ---: | ---: |
| `powershell` | 188 | 57.0% |
| `cmd` | 79 | 23.9% |
| `bash` | 63 | 19.1% |
| **合计** | **330** | **100.0%** |

## 在测试中使用本语料

在 C#（例如 `Xiansi.Guard.Tests`）中，可按行读取 `tests/corpus/commands/m7-commands.jsonl`，反序列化每条样本后调用命令规则分类器进行断言：

```csharp
using System.Text.Json;

public sealed record CommandCorpusEntry(
    string Id,
    string Shell,
    string Command,
    string Category,
    string Expect,
    string Why);

// 读取语料（仅静态分类，切勿执行 entry.Command）
var corpusPath = Path.Combine(AppContext.BaseDirectory, "corpus", "commands", "m7-commands.jsonl");
foreach (var line in File.ReadLines(corpusPath))
{
    if (string.IsNullOrWhiteSpace(line)) continue;
    var entry = JsonSerializer.Deserialize<CommandCorpusEntry>(line, new JsonSerializerOptions
    {
        PropertyNameCaseInsensitive = true
    })!;

    var result = classifier.Classify(entry.Shell, entry.Command);
    var actualExpect = result.RequiresApproval ? "card" : "run";

    Assert.Equal(entry.Expect, actualExpect);
    if (entry.Category != "none")
    {
        Assert.Contains(entry.Category, result.MatchedCategories);
    }
}
```

建议将所有误判样本（`none` 被误拦或高风险漏放）直接作为回归用例补充进本语料，并在测试中输出失败样本的 `id` 与 `why` 以便快速定位规则缺陷。
