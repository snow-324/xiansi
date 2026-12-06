# M9-QQ-0：QQ 协议端调研与实测

- **依据**：`docs/adr/ADR-048-QQ协议端选型与接入设计.md` 第 2 节，`docs/research/06-渠道与平台调研.md` 第 1 节
- **分支**：`review/m9-qq-p0`（基于最新 `master`）
- **独占修改范围**：`docs/research/12-QQ协议端实测.md`、`scripts/spike/qq-endpoint/**`、`docs/handoff/M9-QQ-0-协议端实测.md`
- **严禁修改**：`src/**`、`tests/**`、`ui/**`、`docs/00-项目总方案.md`、`docs/adr/**`

---

## 〇、硬约束（违反任何一条，立即停下来报告）

- **不触发 UAC**：开启 WSL2、安装 Docker 或改系统功能都需要管理员权限，一律由用户本人完成。你只负责列清单。
- **下载前先征得同意**：下载或安装任何东西（包括 `docker pull`）之前，先列出名称、来源 URL、大小和 SHA-256 / digest，等用户回复同意后再做。下载内容放在 `D:\Xiansi\_spike\qq-endpoint\`。
- **不碰真实凭据**：不读取、不使用任何真实 Token、Key 或登录态。
  - 仓库里的配置模板一律写占位符 `<TOKEN>`。
  - 小号的扫码登录由用户亲手完成，你不碰二维码、验证码和账号密码。
- **不碰现有 QQ 环境**：不读写 `D:\缓存\AstBot`，不动用户正在使用的 NapCat 和 AstrBot。
- **不做界面自动化**：不在用户主桌面上操作，也不调用任何输入注入 API。
- **游戏只由用户本人玩**：你只提供采样脚本，在用户玩游戏时只读地采集资源占用。

## 一、阶段 A：调研（不下载、不安装）

产出写进 `docs/research/12-QQ协议端实测.md`，每一条都要附来源链接，查不到的标"待核实"。

1. **候选实现现状**：调研以下项目截至今天的状态——
   - LuckyLilliaBot；
   - Yogurt；
   - Lagrange.OneBot；
   - NapCat 社区镜像（如 `XingYunStar/NapCatQQ`）；
   - 其他仍在活跃维护的 OneBot 11 实现。

   每个项目要写清：
   - 仓库地址和维护是否活跃（最近一次发版日期）；
   - 许可证；
   - 运行原理：是 NTQQ 加注入，还是纯协议；
   - 有没有官方 Docker 镜像；镜像地址、最新版本的 digest；
   - 支不支持正向 WebSocket 服务端，支不支持 Bearer Token；
   - 支不支持 `get_friend_msg_history` 和 `get_group_msg_history` 这两个历史消息接口；
   - 支不支持 `get_login_info`；
   - 是否持久化 `device.json` 一类的设备信息；
   - 有没有 WebUI，能不能关掉；
   - 有没有公开的封号或安全事件。
2. **WSL2 与反作弊的兼容性**：开启 Hyper-V 或 WSL2（虚拟机平台）之后，ACE、EAC、Vanguard 能不能正常工作，有没有已知冲突（看官方说明和社区反馈）。
3. **推荐方案**：给出首选和备选。按 ADR-048 第 2 节的约束，写一份 `docker-compose.yml` 草案，要求：
   - 镜像按 digest 锁定；
   - 端口只绑 `127.0.0.1`；
   - 内存不超过 768 MB、CPU 只用 1 个；
   - 数据卷放在 `D:\Xiansi\connectors\qq\`；
   - 关闭 WebUI；
   - Token 用占位符。
4. **安装清单**：列出用户需要安装或开启的每一项，格式如下表。

   | 名称 | 来源 URL | 大小 | 是否需要管理员 | 用户要做的操作 |
   |---|---|---|---|---|

**阶段 A 结束后停下来**，把调研文档和安装清单交给用户和总负责审阅。拿到同意后才能进入阶段 B。

## 二、阶段 B：搭建（用户装好环境并同意下载以后）

1. 把 compose 文件和协议端配置模板放进 `scripts/spike/qq-endpoint/`。
2. 编写 `scripts/spike/qq-endpoint/sample.ps1`：每 5 秒采样一次，输出 CSV 到 `D:\Xiansi\_spike\qq-endpoint\samples\`。要求：
   - 采集内容：
     - `vmmem` / `VmmemWSL` 进程的工作集内存和 CPU；
     - 容器自身的内存和 CPU（`docker stats --no-stream`）；
     - `nvidia-smi --query-gpu=memory.used --format=csv` 的结果；
     - 当前前台全屏进程名，只读取，不调用任何注入类 API。
   - 脚本只读系统状态，不改任何设置。
3. 编写 `scripts/spike/qq-endpoint/probe.ps1`：用一个只连本机的 WebSocket 客户端（PowerShell 或 .NET 均可）依次验证：
   - 不带 Token 连接会被拒绝；
   - 带 Token 可以连上；
   - `get_login_info` 能返回；
   - 历史消息接口能调通；
   - 收到一条测试私聊的帧，把它的结构**脱敏后**存成样本：QQ 号替换成 `10001` 这类假号码，正文替换成占位文字。这些样本以后要给 P1 的模拟服务使用。
4. 用户用小号扫码登录。之后由你确认 `device.json` 已经持久化：重启容器后，不需要重新扫码。

## 三、阶段 C：实测（用户配合）

| 编号 | 场景 | 时长 | 记录 |
|---|---|---|---|
| C1 | 空闲常驻 | 2 小时 | 内存和 CPU 的曲线，看是否持续增长 |
| C2 | 收发高峰：用户在测试群里连发 50 条消息，含图片 | 10 分钟 | 内存和 CPU 的峰值 |
| C3 | 用户玩一局带内核反作弊的常玩游戏，协议端保持在线 | 一局 | 游戏能否启动、有无反作弊报错、帧率主观感受、显存占用变化 |
| C4 | 同 C3，游戏期间让小号收发 5 条消息 | 一局 | 同上 |
| C5 | Windows 睡眠后唤醒 | 一次 | WSL2 和容器能否自动恢复，WebSocket 能否重新连上 |
| C6 | 重启宿主机 | 一次 | 容器是否随 Docker 自动启动；是否需要重新扫码 |

如果 C3 或 C4 冲突，就按 ADR-048 第 2 节的顺位换备选方案重新测，或者在报告里写明冲突的现象，交给总负责重新决策。

## 四、交付

- `docs/research/12-QQ协议端实测.md`：调研结论、阶段 C 的数据表和曲线摘要、最终推荐（首选实现、版本、digest），以及给 P1 用的 OneBot 帧样本说明（只描述字段结构，不写真实号码和正文）。
- `scripts/spike/qq-endpoint/`：`docker-compose.yml`、配置模板、`sample.ps1`、`probe.ps1`、`README.md`。`README.md` 写清启动和停止的步骤，以及 Token 填到哪里。
- `docs/handoff/M9-QQ-0-协议端实测.md`：做了什么、没做什么、已知问题、下一步。
- 仓库里任何文件都不能出现真实 QQ 号、Token 或登录态；提交前自查一遍。
