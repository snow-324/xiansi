> 由 `scripts/test.ps1` 生成（2026-12-01，按 v0.9.2 修订后：393 个测试，392 通过、1 跳过）。HTML 版在 `artifacts/coverage/report/index.html`（构建产物，不入库）。

# 覆盖率汇总（coverlet，Xiansi.Guard）

| 范围 | 行覆盖 | 分支覆盖 |
|---|---|---|
| 策略核心 Xiansi.Guard.Policy | 100.0% (1292/1292) | 100.0% (976/976) |
| 引擎 Xiansi.Guard.Engine | 92.8% (3212/3462) | 86.1% (904/1050) |
| 通道 Xiansi.Guard.Channels | 91.6% (872/952) | 90.0% (234/260) |
| 存储 Xiansi.Guard.Storage | 91.7% (354/386) | 84.0% (84/100) |
| Win32 / IO 适配层 Xiansi.Guard.Platform | 71.8% (616/858) | 50.8% (186/366) |
| 全部（不含 CsWin32 生成代码） | 88.9% (6346/7136) | 85.1% (2384/2800) |

## 策略核心逐类

| 类 | 行 | 分支 |
|---|---|---|
| Xiansi.Guard.Policy.ActionMatrix | 100.0% | 100.0% (114/114) |
| Xiansi.Guard.Policy.ActionRequest | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.ArgSchema | 100.0% | 100.0% (138/138) |
| Xiansi.Guard.Policy.ArgSpec | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.AutoRule | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.AutoRulePolicy | 100.0% | 100.0% (56/56) |
| Xiansi.Guard.Policy.CardMachine | 100.0% | 100.0% (112/112) |
| Xiansi.Guard.Policy.CardStep | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.Fingerprint | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.FingerprintPolicy | 100.0% | 100.0% (20/20) |
| Xiansi.Guard.Policy.LexicalPath | 100.0% | 100.0% (8/8) |
| Xiansi.Guard.Policy.ModeCommand | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.ModeMachine | 100.0% | 100.0% (70/70) |
| Xiansi.Guard.Policy.ModeState | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.ModeTransition | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.PathNormalizer | 100.0% | 100.0% (88/88) |
| Xiansi.Guard.Policy.PathSyntax | 100.0% | 100.0% (134/134) |
| Xiansi.Guard.Policy.ProbeInfo | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.QuotaPolicy | 100.0% | 100.0% (12/12) |
| Xiansi.Guard.Policy.ReconcilePolicy | 100.0% | 100.0% (48/48) |
| Xiansi.Guard.Policy.ResolvedPath | 100.0% | 100.0% (8/8) |
| Xiansi.Guard.Policy.SlidingWindow | 100.0% | 100.0% (8/8) |
| Xiansi.Guard.Policy.TicketPolicy | 100.0% | 100.0% (56/56) |
| Xiansi.Guard.Policy.Verdict | 100.0% | 100.0% (4/4) |
| Xiansi.Guard.Policy.ZoneConfig | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.ZoneInfo | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.ZoneMap | 100.0% | 100.0% (100/100) |

策略核心 100% 分支覆盖：**达到**
