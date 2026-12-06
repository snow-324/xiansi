# M9-QQ-0 交接记录（阶段 A 调研 + 阶段 B 脚手架）

- **最新分支**：`review/m9-qq-p0-stage-b`（基于 `master` `949edb4`；阶段 A 原分支 `review/m9-qq-p0` 已并入 `master`）
- **日期**：2026-12-06
- **当前状态**：**阶段 A（纯调研）与阶段 B（搭建脚手架与语法/只读自检）均已完成**；待用户安装好 Docker Desktop 并同意 `docker pull` 后，进入阶段 B 实机扫码连通与阶段 C（C1–C6）实测。

---

## 一、做了什么

### 1.1 阶段 A（已完成并合入 `master`）
- 完成 LuckyLilliaBot、Yogurt（`acidify`）、Lagrange.OneBot（V1）、NapCat 社区归档等候选实现的 10 项指标核查，产出 `docs/research/12-QQ协议端实测.md`。
- 核查 WSL2 / Hyper-V 与 ACE、EAC、Vanguard 三大内核反作弊的官方指引与社区反馈。
- 整理本机安装清单（WSL 更新、Ubuntu-24.04、Docker Desktop、数据目录、锁定 Digest 镜像）。

### 1.2 阶段 B 脚手架（本分支 `review/m9-qq-p0-stage-b`）
在 `scripts/spike/qq-endpoint/` 下完成全部 5 项运维与实测脚本落盘：
1. **`docker-compose.yml`**：严格按 `docs/research/12-QQ协议端实测.md` 第 3.2 节与 `ADR-048` 约束编写——锁定 `linyuchen/llbot@sha256:395c1802806fcbfb7c7b272d570f4903b97d7f2c0a6bd2a717b968e3d8761b57`、`platform: linux/amd64`、仅绑 `127.0.0.1:3001:3001`、不暴露 WebUI 3080 端口、`NVIDIA_VISIBLE_DEVICES=none`（0 显存）、`mem_limit: 768m` / `cpus: 1.0`、数据卷 `D:/Xiansi/connectors/qq/data:/app/llbot/data`、`security_opt: [no-new-privileges:true]`。
2. **`config.template.json`**：关闭 `webui` / `milky` / `satori`，仅开启 OneBot 11 正向 WS 服务端（`type: ws`、`port: 3001`、`messageFormat: array`、`token: "<TOKEN>"`），并将 `logLevel` 锁定为 `warn`（避免 `ws.ts` 在 `info` 级别打印 Token）。
3. **`sample.ps1`**（UTF-8 with BOM，兼容 Windows PowerShell 5.1 / 7+）：每 5 秒只读采样输出 CSV 到 `D:\Xiansi\_spike\qq-endpoint\samples\`，采集 `vmmem`/`VmmemWSL` 工作集内存与 CPU 占比、`docker stats --no-stream`、`nvidia-smi --query-gpu=memory.used` 以及当前前台进程名（仅使用只读 P/Invoke `GetForegroundWindow` + `GetWindowThreadProcessId`，零注入 API，不触碰任何 BinScan 禁用 API）。支持 `Ctrl+C`、`STOP` 文件与 `-Once` 单次自检。
4. **`probe.ps1`**（UTF-8 with BOM，纯本机 `System.Net.WebSockets.ClientWebSocket`）：强校验目标主机仅允许 `127.0.0.1` / `[::1]`（遵循 ADR-048，拒绝 `localhost` 与外部地址），依次验证 ① 无 Token 被拒、② 带 Bearer Token 连通、③ `get_login_info`、④ `get_friend_msg_history` / `get_group_msg_history`、⑤ 捕获测试消息帧并自动脱敏（`self_id` → `10000`、`user_id` → `10001`、`group_id` → `20001`、昵称/正文/媒体 URL 全部替换为占位符）输出样本 JSON；另内置 `-SelfTestSanitizer` 离线脱敏自检开关。
5. **`README.md`**：提供完整可复制的大白话操作步骤，覆盖目录准备、填入 Guard 生成的 Token、拉取与启动、扫码登录与重启免扫码复核、跑 `probe.ps1`、游戏实测跑 `sample.ps1` 以及停止清理。

### 1.3 语法与只读自检结果
- **YAML / JSON 格式与约束断言**（Python `yaml.safe_load` / `json.loads`）：`docker-compose.yml` 与 `config.template.json` 全部通过；BinScan 禁用 API 词法扫描 0 命中。
- **Windows PowerShell 5.1 AST 解析**（`[System.Management.Automation.Language.Parser]::ParseFile`）：
  - `sample.ps1`：`tokens=1560, errors=0`（PASS）
  - `probe.ps1`：`tokens=3078, errors=0`（PASS）
- **本机只读运行自检**：
  - `probe.ps1 -SelfTestSanitizer`：PASS（所有合成测试号、昵称、正文、媒体路径均已正确脱敏为 `10000`/`10001` 与占位符）。
  - `sample.ps1 -Label selftest -Once`：PASS（成功写入单行只读 CSV 至 `D:\Xiansi\_spike\qq-endpoint\samples\`，实测本机当前 `vmmem=980.56 MB`、`docker=docker_not_found`、`gpu=2570 MiB`、`fg=chrome`）。

---

## 二、没做什么（严守硬约束）

- **未执行任何下载或安装**：未运行 `docker pull` / `docker compose up`，未下载 Ubuntu / Docker Desktop 安装包，未触发任何 UAC。
- **未触碰禁止范围与旧环境**：未修改 `src/**`、`tests/**`、`ui/**`、`docs/00-项目总方案.md`、`docs/adr/**`；未改动主仓 `D:\ai work\闲思`；未读写 `D:\缓存\AstBot`。
- **零真实凭据**：全部文件不含真实 QQ 号、真实 Token 或登录态。
- **未执行实机扫码与阶段 C（C1–C6）**：当前本机尚未安装 Docker（`sample.ps1` 实测回报 `docker_not_found`），需用户完成安装清单并同意拉取镜像后再运行实机验证。

---

## 三、已知问题与风险提示

1. **Windows PowerShell 5.1 编码要求**：含中文注释/字符串的 `.ps1` 文件在 Windows PowerShell 5.1 下必须带 **UTF-8 BOM**，否则会按 GBK 解析报错；本分支两个 `.ps1` 已统一保存为 UTF-8 with BOM 并经 AST 校验通过，后续修改须保持 BOM。
2. **ACE 反作弊与 WSL2 冲突风险（头号门禁）**：见 `docs/research/12-QQ协议端实测.md` 第二节，需在阶段 C（C3/C4）实机确认用户常玩游戏是否与 WSL2 冲突。
3. **LuckyLilliaBot `direct` 模式持久化和日志注意**：`logLevel` 已设为 `warn` 防 Token 打印；重启免扫码（`device.json` 持久化）与内置签名 CDN 稳定性待阶段 B 实机扫码后验证。

---

## 四、下一步

1. 用户参照 `docs/research/12-QQ协议端实测.md` 第四节完成 WSL 内核检查、`Ubuntu-24.04` 与 Docker Desktop 安装，并确认同意拉取锁定 Digest 的 `linyuchen/llbot@sha256:395c1802...` 镜像。
2. 按 `scripts/spike/qq-endpoint/README.md` 复制 `config.template.json` 到 `D:\Xiansi\connectors\qq\data\config.json` 并填入 Guard 生成的 Token，启动容器并用小号扫码登录，验证 `docker compose restart` 免扫码。
3. 运行 `probe.ps1` 完成 5 步连通性与历史消息接口实测，生成脱敏 OneBot 帧样本供 P1 模拟服务对照。
4. 配合运行 `sample.ps1` 完成阶段 C（C1–C6）实测，并将数据曲线摘要、最终推荐与脱敏帧说明回填至 `docs/research/12-QQ协议端实测.md`。
