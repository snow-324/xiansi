> 由 `scripts/test.ps1` 生成（2026-12-02，M1 修复轮第二轮后：`Xiansi.Guard.Tests` 426 个测试，含 5 个默认跳过的真实回收站测试；`Xiansi.Guard.RedTeam.Tests` 36 个测试，33 通过、3 延后跳过）。HTML 版在 `artifacts/coverage/report/index.html`（构建产物，不入库）。

# 覆盖率汇总（coverlet，Xiansi.Guard）

| 范围 | 行覆盖 | 分支覆盖 |
|---|---|---|
| 策略核心 Xiansi.Guard.Policy | 100.0% (1774/1774) | 100.0% (1350/1350) |
| 引擎 Xiansi.Guard.Engine | 91.8% (3958/4310) | 83.5% (1174/1406) |
| 通道 Xiansi.Guard.Channels | 91.6% (872/952) | 90.0% (234/260) |
| 存储 Xiansi.Guard.Storage | 87.7% (372/424) | 79.0% (98/124) |
| Win32 / IO 适配层 Xiansi.Guard.Platform | 41.4% (1118/2698) | 35.2% (388/1102) |
| 全部（不含 CsWin32 生成代码） | 78.2% (8094/10350) | 75.5% (3244/4294) |

## 策略核心逐类

| 类 | 行 | 分支 |
|---|---|---|
| Xiansi.Guard.Policy.ActionMatrix | 100.0% | 100.0% (146/146) |
| Xiansi.Guard.Policy.ActionRequest | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.ArgSchema | 100.0% | 100.0% (142/142) |
| Xiansi.Guard.Policy.ArgSpec | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.AutoRule | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.AutoRulePolicy | 100.0% | 100.0% (60/60) |
| Xiansi.Guard.Policy.CardMachine | 100.0% | 100.0% (118/118) |
| Xiansi.Guard.Policy.CardStep | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.DisplaySanitizer | 100.0% | 100.0% (240/240) |
| Xiansi.Guard.Policy.Fingerprint | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.FingerprintPolicy | 100.0% | 100.0% (20/20) |
| Xiansi.Guard.Policy.LexicalPath | 100.0% | 100.0% (8/8) |
| Xiansi.Guard.Policy.ModeCommand | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.ModeMachine | 100.0% | 100.0% (70/70) |
| Xiansi.Guard.Policy.ModeState | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.ModeTransition | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.PathNormalizer | 100.0% | 100.0% (88/88) |
| Xiansi.Guard.Policy.PathSyntax | 100.0% | 100.0% (194/194) |
| Xiansi.Guard.Policy.ProbeInfo | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.QuotaPolicy | 100.0% | 100.0% (12/12) |
| Xiansi.Guard.Policy.ReconcilePolicy | 100.0% | 100.0% (48/48) |
| Xiansi.Guard.Policy.ResolvedPath | 100.0% | 100.0% (8/8) |
| Xiansi.Guard.Policy.SlidingWindow | 100.0% | 100.0% (8/8) |
| Xiansi.Guard.Policy.TicketPolicy | 100.0% | 100.0% (64/64) |
| Xiansi.Guard.Policy.Verdict | 100.0% | 100.0% (4/4) |
| Xiansi.Guard.Policy.ZoneConfig | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.ZoneInfo | 100.0% | 100.0% (0/0) |
| Xiansi.Guard.Policy.ZoneMap | 100.0% | 100.0% (120/120) |

策略核心 100% 分支覆盖：**达到**
