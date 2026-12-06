# M9-QQ-0 交接记录（阶段 A：纯调研）

- **分支**：`review/m9-qq-p0`（基于 `master` `974f684`）
- **日期**：2026-12-06
- **阶段状态**：**阶段 A 已完成并暂停，等待用户与总负责审阅确认后再进入阶段 B**。

---

## 一、阶段 A 做了什么

1. 完整阅读了 `AGENTS.md`、`docs/adr/ADR-048-QQ协议端选型与接入设计.md` 与 `docs/briefs/M9-QQ-0-协议端实测.md`。
2. 完成了截至 2026-12-06 的候选 OneBot 11 实现一手源码与镜像仓库核查，产出 `docs/research/12-QQ协议端实测.md`：
   - 逐项覆盖 **LuckyLilliaBot**、**Yogurt（`acidify`）**、**Lagrange.OneBot（V1）**、**NapCat 社区归档（`XingYunStar/NapCatQQ`）**及其他活跃/历史实现的全部 10 项指标，每条均附可验证来源 URL（未实测项标「待核实」）。
   - 核查了开启 WSL2 / 虚拟机平台（Hyper-V）后与 **ACE、EAC、Vanguard** 三大内核反作弊的官方指引与社区实测反馈。
   - 给出了首选与备选方案，并按 ADR-048 第 2 节硬约束起草了 `docker-compose.yml` 与 `config.json` 最小配置模板（镜像按 Digest 锁定、仅绑 `127.0.0.1:3001`、≤768 MB / 1 CPU / 0 显存、数据卷放 `D:\Xiansi\connectors\qq\data`、关闭 WebUI、Token 用 `<TOKEN>` 占位符）。
   - 结合本机现状（WSL2 已启用、无 Linux 发行版、无 Docker），整理了完整 5 列本机安装清单（含官方来源 URL、HEAD 实测下载大小、是否需管理员与操作步骤）。

---

## 二、阶段 A 没做什么（严守硬约束）

- **未执行任何下载或安装**：未运行 `docker pull`，未下载 Ubuntu / Docker Desktop 安装包，未触发任何 UAC。
- **未触碰受限目录与凭据**：未改动 `src/**`、`tests/**`、`ui/**`、`docs/00-项目总方案.md`、`docs/adr/**`；未触碰主仓 `D:\ai work\闲思`；未读写 `D:\缓存\AstBot` 或任何真实 QQ 号、Token、登录态。
- **未进入阶段 B 与阶段 C**：尚未创建 `scripts/spike/qq-endpoint/` 下的 compose 文件、`sample.ps1`、`probe.ps1` 与 `README.md`，也未进行任何实机采样与反作弊测试。

---

## 三、已知风险与关键发现

1. **ACE 反作弊与 WSL2 / Hyper-V 存在高冲突风险**：腾讯游戏安全中心官方指引（`gamesafe.qq.com/article/1181.shtml`）明确点名 Hyper-V、WSL2、VBS/内存完整性会导致部分 ACE 游戏（如《三角洲行动》《无畏契约》国服、《暗区突围：无限》等）弹出虚拟化被占用警告，甚至要求关闭 hypervisor（会导致 WSL2 不可用）。这是阶段 C（C3/C4）的头号门禁风险。
2. **Yogurt 不原生支持 OneBot 11**：源码核查证实 Yogurt（`LagrangeDev/acidify`）仅提供 **Milky** 协议，而非 ADR-048 第 2 节原先假定的 OneBot 11。若因 ACE 冲突被迫放弃 WSL2 转投 Yogurt，需总负责决策是引入 `milky2onebot` 桥接，还是另开 ADR 直接支持 Milky。
3. **Lagrange.OneBot V1 已 Sunset，NapCat 上游已于 2026-11-12 删库**：两者均已无上游维护，其中 NapCat 社区归档许可证为非标准开源协议且存在镜像篡改风险，仅作最后兜底。
4. **LuckyLilliaBot 日志与 `direct` 模式注意事项**：
   - `lucky-lillia-plugin-onebot11` 的 `ws.ts` 在 `info` 级别日志会打印收到的 Token，因此在配置模板中默认将 `logLevel` 设为 `warn`，阶段 B 需复核日志中无 Token 泄露。
   - `NTQQ_MODE=direct` 虽轻量（约 63.7 MB 镜像、无 Electron GUI），但其登录态重启免扫码稳定性与内建签名 CDN 可用性需在阶段 B 实测验证；若不稳定需评估切换 `NTQQ_MODE=native`（容器内官方 Linux NTQQ）。

---

## 四、等待用户与总负责确认的清单

1. **方案确认**：是否同意以 **LuckyLilliaBot `v9.0.11`（`linyuchen/llbot@sha256:395c1802...`）** 作为阶段 B/C 的首选实测对象？
2. **反作弊前置确认**：用户日常常玩的游戏是否包含 **ACE（如《三角洲行动》《无畏契约》国服、《英雄联盟》国服）** 或 **Vanguard**？鉴于本机 WSL2 已开启，建议用户在安装 Docker 前先确认当前常玩游戏在现有 WSL2 状态下能否正常启动且无掉帧，避免白装环境。
3. **安装与下载授权**：请审阅 `docs/research/12-QQ协议端实测.md` 第四节安装清单：
   - 由用户亲手完成：检查 WSL 内核版本（`wsl --update`）、安装 `Ubuntu-24.04`（约 667.4 MB）、安装 Docker Desktop for Windows（约 575.9 MB，推荐 Per-user 模式 + WSL 2 后端，数据盘放 D 盘）、新建 `D:\Xiansi\connectors\qq\data`。
   - 回复确认是否授权在阶段 B 拉取 `linyuchen/llbot@sha256:395c1802806fcbfb7c7b272d570f4903b97d7f2c0a6bd2a717b968e3d8761b57`（`linux/amd64` 约 63.7 MB）并开始搭建 `scripts/spike/qq-endpoint/`。
