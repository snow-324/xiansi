# Hermes Agent 能力与改造评估（04）

> 评估日期：2026-11-30 · 对象：`NousResearch/hermes-agent`（MIT，`pyproject.toml` 版本字段为 0.0.0，发布版本 v0.23.5，2026-11-27）
> 问题：能否把它拆掉全部操作电脑的工具、关进 MXC 进程容器（`ui.disable=true`），只通过 Guard 的命名管道 MCP 工具做事，作为闲思的「大脑」。
> 方法：只读。**说明一个限制：** 这次能稳定读到的是官方文档（`website/docs/`）、`pyproject.toml` 和少量源码页面；GitHub 网页树视图只返回了目录名，没有读到 `tools/`、`persistence/`、`run_agent.py` 等核心源码文件的内容。因此下面凡是「以源码为准」的地方，我实际依据的是**文档**，源码级细节一律标「待核实」。没有下载、安装、运行任何东西。
> 与 `01`、`02` 号报告不重复，只写新增内容。

---

## 0. 结论先行

- **倾向：不采纳整体改造，自研薄大脑。** Hermes 不是不能拆，而是**拆完以后剩下的部分不多，而它带来的依赖和维护成本很大**：
  1. 核心依赖**固定 Python 3.14**（`requires-python >=3.11,<3.15`，但文档说只真正支持 3.14），与总方案选定的 3.13 冲突；依赖树包含 `pywin32`、`winrt`、`browser-harness`、`Pillow`、`fastapi`、`cryptography` 等几十个包，在 `ui.disable=true`（禁 Win32k）的容器里大概率有导入失败（待实测）。
  2. **上游节奏极快**：v0.23.4 一个窗口 1122 次提交、229 个 PR；v0.23.5 约 4 天后又是 1262 次提交、338 个 PR；每天都有 canary 构建。锁版本后要分叉维护「默认拒绝」的拆除补丁，几乎等于每次升级都重新验证一遍。
  3. 要改的四件事（游戏让路、来源标记、中文检索、花费上限）里，**有三件最干净的做法恰好是「不用 Hermes 的那一块」**（见第 5 节）：花费和让路放到 Guard/Core 一侧，记忆自己做。
- **可以拿走的，是它的设计思路而不是代码**：cron 的 `wakeAgent:false` 预检脚本（不调模型的跳过）、`[SILENT]` 静默、`pre_tool_call` 失败即关闭的钩子语义、技能的 `write_approval` 暂存审批和只追加账本、curator 的归档不删除。这些在 01、02 号报告里已建议借鉴，这里补充了它们的具体形态。
- **如果仍想保留 Hermes 这条路**，最小代价的做法是：**把它当作可替换的外接大脑，通过 Guard 的 MCP 接口接入**，而不是把闲思的 Cycle 建在它的内部。M3 开头先做第 7 节的 2 天验证，任何一项不通过就彻底放弃。

---

## 1. 它能操作电脑到什么程度（文档已核实）

### 1.1 能力清单

| 类别 | 工具/功能（文档名称） | 说明 |
|---|---|---|
| **图形界面操作** | `computer_use`（工具集 `computer_use`） | 后台截图、点击、输入、滚动、拖拽；读 UIA 控件树，或用「som」编号截图/坐标；Windows 上 **`SendInput` + `PostMessage`**，由开源的 `cua-driver` 经 MCP（stdio）驱动。文档说驱动「**默认已安装**」，Windows 安装时不要权限。叠加层光标显示动作位置。 |
| **Shell** | `terminal`、`process_manage`（工具集 `terminal`） | Windows 上命令经 **Git Bash** 运行（需要 Git for Windows，安装器会自动装）。后端：`local`（无隔离）、`ssh`、`docker`、`modal`、`daytona`、`vercel_sandbox`，以及插件后端（`singularity`、`sprites`）。 |
| **文件** | `read_file`、`write_file`、`patch`、`search_files`（工具集 `file`） | `write_file`/`patch` 永远不能写 OS 或 Hermes 的凭据存储；可用 `HERMES_WRITE_SAFE_ROOT` 限定写入根目录。文档明说：`terminal` 仍可绕过，所以只是纵深防御。 |
| **代码执行** | `execute_code` | 在**宿主机的子进程**里跑 Python，脚本通过自动生成的 `hermes_tools.py` 回调工具（Windows 上是**回环 TCP**）；本地后端每会话保持持久内核；`project` 模式默认用当前工作目录。 |
| **浏览器** | `browser_exec`、`browser_cdp`、`browser_dialog`、`browser_vault`（`browser-harness`，CDP 引擎） | 依赖浏览器；MSIX 包捆绑 Node，浏览器工具使用 Node。 |
| **网页** | `web_search`、`web_extract`、`x_search` | 有 SSRF 防护（私网、回环、链路本地、云元数据）；**`terminal` 和 `web_search` 不受 URL 防护覆盖**。 |
| **编排** | `delegate_task`、`todo_list`、`clarify`、`kanban_*` | 子 Agent、看板。 |
| **自动化** | `cronjob_manage`、`/loop`、`/goal` | 见第 4 节。 |
| **记忆/技能** | `memory`、`session_search`、`skill_manage`、`skill_view`、`skills_list` | 见第 4 节。 |
| **媒体、桌面界面** | `vision_analyze`、`image_generate`、`text_to_speech`；`desktop_ui` 工具集（`read_terminal`、`desktop_preview`、`gui_tour` 等） | 与 Hermes Desktop 配套；也有 `pets`、语音唤醒等周边功能。 |
| **消息渠道** | 15+ 平台（Telegram、Discord、Slack、WhatsApp、飞书、微信等） | 网关常驻进程。 |

### 1.2 默认在宿主机上能做到什么

- 默认 `local` 终端后端**没有任何隔离**，权限等同于运行它的用户；只有「危险命令检测」这一层（递归删除、`chmod 777`、`mkfs`、`curl | sh`、`bash -c` 等的模式匹配）。
- 审批默认 `approvals.mode: smart`：由**辅助大模型判断风险**，文档与社区审计（issue #7826）都指出这个判断本身可被提示注入。`off`/`--yolo` 可全部放开，仅留硬黑名单（根目录清空、fork 炸弹、裸盘写入）。
- 无人值守场景（`cron_mode`、`single_query_mode`、`unattended_mode`）默认 `deny`，这点比 OpenClaw 谨慎。
- **文档原话是「shell-command policy, not a sandbox」**：Hermes 自己不把这些当边界。

---

## 2. 能不能拆干净

### 2.1 逐项能否关掉

| 能力 | 关闭方式 | 是否需要改代码 |
|---|---|---|
| `computer_use` | 工具集默认不在默认 `hermes-cli` 集合里（需 `hermes -t computer_use` 或配置启用）；可 `agent.disabled_toolsets`；可在安装时 `--skip-computer-use` / `hermes pm install --without cua-driver` | 配置即可；**但驱动二进制默认随装**，必须在安装/打包阶段排除，否则存在一个可被 MCP 调起的 `cua-driver`（待核实它是否会被无意拉起） |
| `terminal`、`process_manage` | `agent.disabled_toolsets: [terminal]` | 配置即可（文档范围内） |
| `file` | 同上 | 配置即可 |
| `code_execution` | 文档**没有**写专门的关闭键（只写了 `strict` 模式和限额）；可用 `agent.disabled_toolsets: [code_execution]`（通用机制，**待核实**对该工具集有效） | 待核实 |
| `browser`、`web`、`search`、`x_search` | 同样靠 `disabled_toolsets` | 配置即可；但注意文档提示 `web_search` **不在** `browser` 工具集里，关了 `browser` 不会去掉它 |
| `delegation`、`kanban`、`discord*`、`messaging` | 同上 | 配置即可 |
| `cronjob`、`memory`、`session_search`、`skills` | 同上 | 配置即可；但关了就失去第 4 节的可复用部分 |
| 消息网关 | 不启用任何平台适配器 | 配置即可 |
| 内置的 `hermes_tools.py` RPC、hooks 目录、gateway hooks | gateway hooks 放在 `~/.hermes/hooks/`，**在进程内无沙箱运行，放文件即生效** | 需要保证该目录不可被 Agent 写入（容器 ACL 解决） |

- **只有「`--toolsets` 白名单」和 `safe` 工具集**（`web_search`、`web_extract`、`vision_analyze`、`image_generate`），**没有文档化的「只用外部 MCP」运行模式。** 文档明确说「没有专用的最小或 MCP-only 模式」，能否让 `--toolsets` 只含 `mcp-<server>` 达到真正的 MCP-only，文档没有保证，**待核实**（这是 M3 验证项之一）。
- 工具集机制是**集合运算**，文档承认「`all`/`*` 通配不启用 kanban/catalog」「某些工具还依赖后端或凭据检查」——意味着新版本新增的工具集，默认是开还是关，要靠每次升级核对；这是维护风险的来源。
- 更可靠的兜底：**`pre_tool_call` 插件钩子**。它能返回 `{"action":"block"}`，且**回调超时或抛异常时失败即关闭**（`plugins.hook_callback_timeout` 默认 30 秒）。可以写一个钩子，**只放行名字以 `mcp_guard_` 开头的工具**，其余一律阻断，作为第二道闸。但钩子运行在 Hermes 进程内，和 Agent 同处容器，**是纵深防御，不是边界**；真正的边界仍是 MXC 容器 + Guard。

### 2.2 它作为 MCP 客户端支持什么传输

- **stdio**：`command`/`args`/`env`/`cwd`，子进程环境只带你配置的 `env` 加一小组安全变量（不继承完整环境）。
- **Streamable HTTP**：`url`/`headers`，支持 OAuth 2.1、mTLS、代理。
- **SSE**：旧传输，带自动回退。
- **命名管道 / Unix 套接字：文档没有提及，视为不支持。**
- 其他：工具过滤 `tools.include`/`tools.exclude`（fnmatch 通配，`include` 优先）；`resources:false`、`prompts:false` 去掉包装工具；工具命名 `mcp_<server>_<tool>`；`sampling` 默认**开启**（服务器可以反过来请求模型采样，有 `max_rpm`、`max_tokens_cap` 限制），**需要在 Guard 的配置里显式关掉**；`elicitation` 默认开；首次连接失败有指数退避，持续失败会「停放」并移除其工具；`lazy: true` 可延迟连接。

### 2.3 命名管道怎么接

- **stdio 中转可行（推理，待实测）**：在 Hermes 的 `mcp_servers.guard.command` 里放一个极小的 Python 垫片，它读写自己的 stdin/stdout，把 MCP 帧转发到 `\\.\pipe\xiansi-guard`。垫片由 Hermes 在容器里启动，所以**命名管道的 ACL 必须授予该容器的 AppContainer SID**，且垫片本身也受容器策略限制（只有 Python 和 cmd 能运行，Python 垫片符合）。
- 需验证的点：① AppContainer 打开命名管道是否需要把管道放在 `\\.\pipe\` 下并授予 `ALL APPLICATION PACKAGES` 或具体 SID 的 ACL；② Hermes 对 stdio 子进程的环境过滤、重启策略（`max_lifetime_seconds`、`idle_timeout_seconds`）会不会导致垫片被频繁拉起；③ MCP 帧大小和超时（工具调用 `timeout`，发现阶段 120 秒预算）。
- **一个替代**：不用管道，用 Streamable HTTP + 回环地址。但这需要容器放开 `hostLoopback`，与「沙箱碰不到本地 API」的原则冲突（见 01 号报告 A.2），因此**管道更优**，也就是你们已经选的方案。

---

## 3. 能不能关进容器

### 3.1 运行时依赖（`pyproject.toml` 已核实）

- **Python：** `requires-python >=3.11,<3.15`，但注释说只有 3.14 是真正支持版本，核心依赖都「门控到 Python ≥ 3.14」并**精确固定版本**。Windows 安装器通过它的包管理器自动准备 Python 3.14。**与总方案的 3.13 冲突**，要么容器里单独放一份 3.14（空间代价，C 盘紧张），要么放弃。
- **核心依赖（几十个）**：`openai`、`httpx[socks]`、`requests`、`aiohttp`、`websockets`、`rich`、`prompt_toolkit`、`pydantic`、`croniter`、`PyJWT[crypto]`、`cryptography`、`Pillow`、`pillow-heif`、`resvg-py`、`qrcode`、`fastapi`、`uvicorn`、`watchfiles`、`browser-harness`，Windows 上还有 `psutil`、`pywinpty`、`pywin32`、`winrt` 系列、`tzdata`、`concurrent-log-handler`。`anthropic` 在可选 extras 里。
- **Node / 浏览器：** `pyproject` 里没有 Node 或 Playwright，浏览器靠 `browser-harness`（CDP）；MSIX 包捆绑 Node（浏览器工具用）。纯 Python 安装是否能完全不碰 Node，**待核实**。
- **子进程：** 终端工具要 Git Bash（需要 `bash.exe`）；`execute_code` 要子 Python；网关/仪表盘要 `uvicorn`、`ptyprocess`/`pywinpty`；MCP stdio 服务器、`cua-driver` 都是子进程。

### 3.2 读写目录与网络

- **数据目录：** 默认 `%LOCALAPPDATA%\hermes\`（配置、凭据、会话、插件、技能、日志、`.env`），可用 `HERMES_HOME` 或安装参数改；此外 `~/.hermes/cron/`（`jobs.json`、`executions.db`、输出）、`~/.hermes/memories/`、`state.db`、`.hermes/pending/skills/`、`skills/.archive/`、`logs/curator/`、`cache/exec/`。放到 `D:\Xiansi\...` 下并把该目录设为容器可写即可。
- **MSIX 路径坑：** 文档提到打包（WindowsApps）工具从外部 Python 进程启动会出现 `WinError 5`。容器里应使用**源码/脚本安装**而不是 MSIX。
- **对外网络：** ① 模型接口（`providers:` 里的 `api`，如 DeepSeek；Anthropic 协议见 3.3）；② 本地 Ollama（`http://127.0.0.1:11434`，若走 Hermes 内部嵌入）；③ MCP（管道）；④ **可能的遥测/更新检查**：`cua_telemetry` 默认关；其他更新检查、`allow_lazy_installs`（按需联网安装依赖）的默认行为需确认并关闭（待核实）。

### 3.3 模型接口

- **OpenAI 兼容**：支持（`providers:` 自定义端点、`transport: openai_chat`、`extra_headers`、`discover_models`、`capabilities`）。
- **Anthropic 原生协议**：支持（`anthropic_messages` 路由，`anthropic` 在可选 extras）。还有 `codex_responses`、`bedrock_converse`。
- 所以**模型层可用，且支持把所有请求指向闲思自己的本地代理**（见 5.4）。

### 3.4 在 `ui.disable=true` 的 AppContainer 里预计会遇到的问题（推断，待实测）

| 问题 | 原因 | 影响 |
|---|---|---|
| 只有 Python 和 cmd 能运行（你们 M0 的实测结论） | Git Bash（`bash.exe`）、Node、浏览器、`cua-driver` 都起不来 | `terminal`、`browser`、`computer_use` 本来就要关，这正好；但 **MCP 的 stdio 服务器如果不是 Python 脚本就不能用** |
| `pywin32`、`winrt`、`pywinpty` 导入 | `ui.disable` 禁用 Win32k，涉及窗口、GDI、桌面的模块导入或初始化可能失败 | 核心依赖里这些包是否被**无条件导入**，待核实；若是，需要改代码或给依赖打补丁 |
| MSIX / WindowsApps 路径 | 容器对 WindowsApps、`C:\Program Files` 的 ACL | 用源码安装到 D 盘并授予读 |
| Python 3.14 运行时 | 须放在容器可读的位置，且与主程序 3.13 并存 | 空间与维护 |
| 回环 TCP | `execute_code` 在 Windows 用回环 TCP 做 RPC；若关闭 `code_execution` 则无影响 | 已关闭 |
| 网络 | `network.egress` 只认 IP/CIDR，无域名；大模型接口域名要么固定 IP（不现实），要么走本地代理 | 引向「所有模型请求走闲思自己的代理」 |
| 容器内文件系统 | 需要在 `D:\Xiansi\...\hermes` 下授予读写；其他全部拒绝 | OK |
| 启动时间与自更新 | 多个服务（仪表盘、网关）默认会起 | 需要配置成最小进程集 |

---

## 4. 可复用的部分

### 4.1 定时任务与自我唤醒（可复用，难度：低到中）

- **实现：** 网关守护进程每 60 秒一个 tick；任务存 `~/.hermes/cron/jobs.json`，执行账本 `executions.db`（claimed → running → completed/failed/unknown）；一次性、间隔、自然语言、cron 表达式、ISO 时间戳；支持时区、**补跑一次**的宽限期。
- **Agent 自排任务：** 通过 `cronjob_manage`；**cron 运行的会话默认不能创建任务**，开 `cron.allow_agent_scheduling: true` 才放开（这是防失控的默认值，值得保留）。
- **不调模型的跳过：** 预检脚本打印 `{"wakeAgent": false}` 即跳过 LLM；`no_agent` 任务只跑脚本；Agent 回复 `[SILENT]` 抑制投递；`cron.preflight` 在任何 LLM 调用前校验配置。
- **每次运行是全新会话**，不带历史；靠 `context_from`、`continuity=true` 选择性携带——这与闲思「每个周期从记忆回忆」一致。
- **适配要点：** 任务脚本必须放在 `$HERMES_HOME/scripts/`；网关常驻进程要先起来；Windows 下自启靠计划任务，**注册网关任务会弹一次 UAC**（运行时非提权）——你们由 Supervisor 拉起，不用它。
- **与闲思的差距：** 它是**固定的任务表**，不是「按驱动力评分选一个」。闲思的 Cycle 状态机、驱动力评分、单周期预算都要自己写（本来就计划自己写）。

### 4.2 记忆（可复用度低，难度：高）

- **内置：** `MEMORY.md`（2200 字符）、`USER.md`（1375 字符）两个小文件，会话开始时作为**冻结快照**注入系统提示（保持前缀缓存）；`memory` 工具支持 `add/patch/remove`；超限不自动压缩，由 Agent 自己整理；`write_approval: true` 时非交互写入先暂存，用户批准才生效；有注入/外泄模式扫描。
- **会话检索：** 会话存 `~/.hermes/state.db`（SQLite），`session_search` 用 **FTS5**，约 20 毫秒/查询，无模型调用。**分词器与中文处理文档没写；`persistence/sqlite/_schema_ddl.py` 里应有 DDL，我没能读到，待核实。** 能否改成两字切分取决于它是不是用的外部内容表和触发器、查询是否经过一层封装，需要看源码。
- **外部记忆提供者（插件）：** Honcho、Hindsight、Supermemory、Mem0、OpenViking、Holographic 等，**与内置记忆并存，同时只能激活一个**，通过 `memory.provider` 选择；钩子是「上下文注入、轮前预取、轮后同步、会话结束提取、镜像内置写入、注册自己的工具」；所有交给提供者的数据先过**密钥打码**（只打码形似密钥的，不打码任意口令）。
- **嵌入接 Ollama：** 通用嵌入接口**没有**文档；只有 Mem0 OSS 提供者说支持 `ollama` 嵌入器（需要 qdrant 或 pgvector 作为向量库）。要 bge-m3 + SQLite 的闲思方案，需要**自己写一个记忆提供者插件**，而插件接口的具体类/方法文档里没给（指向开发者指南「Memory Provider Plugins」，未读到，**待核实**）。
- **判断：** 内置记忆太小、没有来源标记、没有置信度，闲思的 6 层记忆不能靠它。**实际可复用的只有 `session_search` 这种会话全文检索和冻结快照思路**，其余要自己做。

### 4.3 SOUL.md（可复用，难度：低）

- 默认位置 `$HERMES_HOME/SOUL.md`；**只在 Hermes 主目录查找，不查工作目录**；内容原样占据系统提示的第一个槽位（身份位），不加包装；为空或读不了就回退内置默认身份；有提示注入扫描，但对用户自己的 `SOUL.md` 只警告不拦截；超长会被截断，阈值文档没给。
- 与闲思的「核心记忆 Markdown」一致，**直接对应总方案 §6 第一层**。借用成本低；闲思也完全可以自己拼系统提示，没有必要为此引入 Hermes。

### 4.4 技能生命周期（部分可复用，难度：中；安全上要谨慎）

- **存放：** `~/.hermes/skills/<name>/SKILL.md`（YAML 头 + 正文，可带 `references/`、`scripts/` 等）；渐进披露（`skills_list` → `skill_view` → 指定文件）。
- **创建：** `skill_manage`（`create/patch/delete/write_file/remove_file`），约每 10 个回合由后台「自我改进复盘」分叉触发；`/learn` 可从目录、网址、笔记或当前会话生成。
- **curator：** `active → stale → archived`，**不会自动删除**（`archive` 可恢复，`purge` 要手动）。**阶段 1 是确定性的、不调模型**；阶段 2 是 LLM 合并，默认关闭，先打 tar.gz 快照。触发是**空闲时**而不是 cron（间隔 168 小时、最少空闲 2 小时）。**阈值文档自相矛盾：** 配置默认写 `stale_after_days: 14`、`archive_after_days: 30`，只有一段说明写 30/90 天。我在 01 号报告里写的「30 天过期 90 天归档」应按**14/30 为配置默认值**更正（文档内部矛盾，待核实源码）。
- **审计与回滚：** 只追加账本 `.curator_ledger.jsonl`，内容寻址的前后文件；`hermes curator rollback`。`pin`（阻止删除）、`lock`（阻止修改；文档自称「是策略检查，不是沙箱」）。
- **安全：** `skills.write_approval: true` 把所有 `skill_manage` 写入暂存到 `~/.hermes/pending/skills/` 等用户批准；`skills.guard_agent_created` 是独立的内容扫描；hub 安装有扫描与信任等级，`dangerous` 不能被 `--force` 覆盖。
- **判断：** **思路很值得抄**（暂存审批、账本、确定性归档、不自动删除），代码本身不必引入——因为闲思的技能库规定「只在沙箱里执行、不给主机加工具」（总方案 §8），范围小得多。

---

## 5. 评审要求的 4 项改造：改动量估计

> 估计基于文档和结构，没读核心源码，数字是量级，误差可能是 2 倍以上，且上游每周变化。

### 5.1 接入游戏让路

- **做法一（推荐，几乎不改 Hermes）：** 让让路逻辑留在闲思的 Sensors/Supervisor。网关 cron 的 tick 通过「预检脚本返回 `wakeAgent:false`」就能在不调模型的前提下跳过；脚本只读 Sensors 写入的一个状态文件（例如 `D:\Xiansi\data\state\quiet.flag`）。
- **周期进行中的打断：** 写一个插件钩子 `pre_tool_call`（在容器内，失败即关闭）：状态文件为「静默」时对每个工具调用返回 `block`；`pre_llm_call` 同理可阻止下一轮模型调用。
- **改动：** 一个 Python 插件 + 一个预检脚本，约 **150–300 行**；不改 Hermes 本体。不足：钩子和 Agent 同处一个容器，Agent 理论上能被注入后绕过，所以**最可靠的打断仍在 Guard 一侧**（Guard 拒绝所有工具调用，并由 Supervisor 暂停/终止容器），这部分与是否用 Hermes 无关。

### 5.2 记忆来源标记与污点传播

- **Hermes 现状：** 记忆条目没有来源字段，`memory` 工具由模型自己决定写什么；「污点」是个**数据流问题**：外部网页内容进入上下文后，模型写入记忆时 Hermes 无从得知哪些内容来自外部。
- **可行做法：** 污点由 **Guard 一侧**维护——Guard 是模型唯一的工具提供者，它知道「本周期是否调用过返回外部内容的工具（网页抓取等）」，于是该周期之后的所有记忆写入都带「受污染」标记，并**强制走 Guard 的记忆写入工具**（`mcp_guard_memory_write`），而把 Hermes 自带的 `memory`、`skill_manage` 关掉。
- **改动：** 在 Hermes 内几乎为零（关闭工具集）；在 Guard/Core 一侧约 **300–600 行**（周期内的污点状态、写入工具、做梦时的来源闸门）。若改为在 Hermes 内实现，需要同时改 `memory` 工具、`skill_manage`、提供者钩子和会话压缩（`post_compaction` 会丢失来源），**不推荐**。
- **结论：** 这一项本质上是在说「记忆应该由闲思自己做」。

### 5.3 中文两字切分 + 嵌入只用 CPU

- **两字切分：** 需要改 `session_search` 的 FTS 表（分词器/预切分）和写入路径，位置大致在 `persistence/sqlite/_schema_ddl.py` 与会话搜索实现（`persistence.conversation.search`）一带（待核实）；还需要数据迁移，且**上游的 schema 迁移每个版本都可能变**。估计 **200–500 行**加迁移测试，并且每次升级要重新回归。
- **嵌入只用 CPU：** Hermes 本身不算嵌入；这是 **Ollama 一侧的配置**（`num_gpu=0` 之类，待核实具体选项名），不必改 Hermes。bge-m3 接 Hermes 需要自写记忆提供者插件（接口文档待核实），**约 300–600 行**。
- **更省事的做法：** 闲思自己的 Memory 模块直接做二元组切分、bge-m3 在 CPU 上嵌入，经 Guard 的 MCP 工具暴露给大脑。Hermes 的 `session_search` 关掉。**这是又一项「不用 Hermes 的那一块」。**

### 5.4 花费计量与上限联动

- **Hermes 现状：** 仪表盘有按模型的 token 与费用分析，但文档**没有硬预算上限**（`/goal` 只有回合数上限，`goals.max_turns` 默认 20；没写金额上限）。MCP 配置里有 `spend_limit`、`tool_costs` 键，但文档没解释，**待核实**，看起来是 MCP 工具成本，不是模型花费。
- **做法一（推荐，零改动）：** **所有模型请求都指向闲思 Core 里的本地 LLM 代理**（把 `providers:` 里的 `api` 指到它）。计量、价格、月度账本、熔断、隐私过滤、路由档位全部在代理一侧完成，Hermes 完全无感。这与总方案 §10 的 LLM Router 本来就是一回事，需要容器为这个本地代理放开出站（MXC 的 `networkProxy` 模式，`allowedProxyPeer` 校验对端）。
- **做法二（改 Hermes）：** 用 `post_api_request` 钩子读 usage 写账本，用 `pre_api_request`/`pre_llm_call` 钩子在超限时阻断。约 **100–200 行**插件。但钩子在容器内，可信度弱于代理。
- **结论：** 做法一，而且它再次说明「模型调用层」应当属于闲思，不属于 Hermes。

### 汇总

| 改造项 | 在 Hermes 内的改动 | 更优做法 | 更优做法的位置 |
|---|---|---|---|
| 游戏让路 | 插件钩子 + 预检脚本，约 150–300 行 | 同左，外加 Guard 一侧强制 | 主要在 Sensors/Guard |
| 来源标记与污点 | 不建议在内部做 | Guard 维护污点，关闭 Hermes 记忆与技能写入 | Guard/Core，300–600 行 |
| 中文切分 + CPU 嵌入 | FTS 改造 200–500 行 + 提供者插件 300–600 行，且随上游漂移 | 闲思自己的 Memory | Core |
| 花费与上限 | 钩子 100–200 行 | 本地 LLM 代理 | Core |

---

## 6. 维护风险

- **许可证：** MIT（`pyproject` 已核实）。无许可证障碍。可选依赖和技能中心（hub）里的技能有各自的许可，**不要安装 hub 技能**。
- **发布节奏（已核实）：** 近 7 天内：v0.23.3 → v0.23.4（11-23）→ v0.23.5（11-27），其间每天 1–2 个 canary；单个稳定版是 **1100–1300 次提交、220–340 个 PR 的汇总**。发布说明很短，没有「破坏性变更」小节，迁移靠代码里的迁移逻辑（例如平台适配器移出核心变成插件、`hermes gateway migrate --backends`）。**锁定版本后，每次想吸收安全修复，都要合并一大块变化。**
- **本体已在重构：** `hermes_state.py` 现在只是转发层，实际存储在 `persistence/` 包（`conversation`、`gateway`、`housekeeping`、`sqlite`、`workers` 等子包）。这说明内部结构仍在大幅调整，**针对内部文件的补丁寿命很短**。
- **依赖面：** 核心依赖都精确固定到 Python 3.14，意在降低供应链风险，但也意味着你们的 Python 版本被它绑死；在容器里额外放一份 3.14，要预留空间。
- **已知安全问题（第三方来源，需以 GHSA 原文为准）：**
  - 多个提示/上下文注入类 CVE：`agent/skills_guard.py`（CVE-2026-9353，≤2026.4.23，中危）、`agent/prompt_builder.py` 的 `scan_context_content`（CVE-2026-9366，<0.15.0，据称 0.15.0 修复）、`tools/skills_tool.py` 的 `skill_view`（CVE-2026-10220，CVSS 7.3，**据报道无官方修复**）、`run_agent.py` 的上下文压缩（CVE-2026-10221，中危）、记忆工具集的访问控制（CVE-2026-18993，≤0.16.0，低危）。多个报告人称厂商未回应；版本范围和修复状态各来源不一致。
  - 社区审计 issue #7826：默认配置下发现 4 个严重、9 个高危；Agent 可写 `~/.hermes/skills/*.md`，**下次会话加载，形成持久提示注入**；技能扫描**只是正则**，Agent 自己创建的技能遇到危险内容只得到 `ask` 而非 `block`；智能审批用的辅助模型本身可被注入。
- **分叉维护成本（定性估计）：** 如果拆除补丁只限于**配置 + 外部插件**（`disabled_toolsets`、钩子、`HERMES_HOME`），成本较低，且升级时只要回归测试；如果需要改核心源码（FTS、记忆、审批、驱动安装），则是**长期的 rebase 工作**，按上游一周一千多次提交的节奏，个人项目撑不住。因此「**只做配置与插件、不改核心**」应当是采用 Hermes 的硬约束，而这直接排除了 5.2、5.3 的内部做法。

---

## 7. 结论与 M3 开头的验证项

### 7.1 选择

**「不采纳，自研薄大脑」**，理由：

1. **拆完剩下的价值很小**：关掉 shell、文件、代码执行、浏览器、网页、计算机使用、委派、记忆、技能写入之后，Hermes 能给你的只剩「一个通用的工具调用循环 + cron 表 + 模型客户端」。这三样闲思都要定制（驱动力评分、花费账本、LLM Router），而且总方案本来就计划自写；其中模型客户端只需要 openai 和 anthropic 两个官方 SDK。
2. **四项改造里有三项最优解在 Hermes 之外**（污点、中文检索与嵌入、花费），改内部只会增加与上游的分叉。
3. **环境不匹配**：Python 3.14 固定、依赖庞杂、Win32k 禁用下的导入风险、MSIX 路径问题、上游日更。
4. **安全姿态不匹配**：Hermes 的默认是「尽量放开、靠审批」，已有多个注入类 CVE 和持久提示注入的审计结论；闲思的方案是「能力不存在」。把前者装进后者的容器里，仍然要信任它内部的几万行代码不会拉起意外通道。

**保留的接口：** 把 Guard 的 MCP 接口做成**独立、符合标准的服务**。这样未来想试 Hermes、OpenClaw 或别的 Agent 当大脑，只是在它们的 `mcp_servers` 里加一项，不影响闲思本体。这是在 02 号报告里建议的「护栏层可独立复用」的具体落地。

### 7.2 如果要保留改造 Hermes 的可能，M3 开头先验证（建议用 2 个工作日限时）

只要**任何一项失败**就按 7.1 执行：

1. **能否在容器里安装并启动「最小进程集」**：Python 3.14 + 仅 `mcp`、`openai`（或 `anthropic`）所需依赖，**不装** `computer-use`、浏览器、消息平台；确认 `ui.disable=true` 下 `import` 全部成功（重点：`pywin32`、`winrt`、`pywinpty`、`browser-harness` 是否被无条件导入）。
2. **MCP-only 能否成立**：配置 `agent.disabled_toolsets` 关闭所有内置工具集后，列出 Agent 实际可见的工具名；期望只有 `mcp_guard_*`。同时验证**未来新增的工具集默认不会开启**（读发布说明中的新增工具集）。
3. **命名管道中转**：stdio 垫片 + `\\.\pipe\` ACL 授予容器 SID，一次完整的 MCP 初始化、列工具、调用往返；并验证 `sampling` 和 `elicitation` 被关闭。
4. **所有模型请求只走本地代理**：`providers:` 指向本地代理，容器 `network` 设为 `egress deny` + `networkProxy` 回环端点；确认**没有任何其他出站**（遥测、更新检查、`allow_lazy_installs`、Hermes 自带的 Tool Gateway/Nous Portal 默认路由）。
5. **钩子失败即关闭的真实行为**：写一个 `pre_tool_call` 白名单钩子，故意让它崩溃或超时，确认工具被阻断；并确认 Agent 无法修改钩子文件、`config.yaml`、插件目录（容器 ACL）。
6. **cron 在无 UAC 路径下的运行**：不使用它的计划任务注册，由 Supervisor 拉起；确认「预检脚本返回 `wakeAgent:false`」确实不产生模型调用（用本地代理的计数验证）。
7. **升级演练**：从 v0.23.5 升到下一个稳定版，统计需要修改的配置/钩子；超过半天就判定维护成本不可接受。
8. **读源码确认**：`persistence/sqlite/_schema_ddl.py` 的 FTS 分词器；`agent.disabled_toolsets` 的实际实现；`code_execution` 能否被关闭；`cua-driver` 是否会被启动期自动拉起。这些我只读到了文档，没读到源码。

### 7.3 对总方案的小修改（只与本评估相关）

- §10 LLM Router 明确为**本地代理进程**，所有大脑（无论自研还是外接）都只能通过它调用模型。
- §9 Guard 的 MCP 接口按标准 MCP 实现，并规定 `sampling`/`elicitation` 关闭。
- §8 技能库借鉴 Hermes：暂存审批、只追加账本、确定性归档、不自动删除、agent 创建的技能不进核心记忆。
- 01 号报告 1.2 节里 Hermes 技能的「30 天过期 / 90 天归档」应更正为「配置默认 14/30 天，文档另一处写 30/90，待核实」。

---

## 8. 来源

- 官方文档（GitHub 仓库 `website/docs/`）：[security](https://raw.githubusercontent.com/NousResearch/hermes-agent/main/website/docs/user-guide/security.md) · [windows-native](https://raw.githubusercontent.com/NousResearch/hermes-agent/main/website/docs/user-guide/windows-native.md) · [computer-use](https://raw.githubusercontent.com/NousResearch/hermes-agent/main/website/docs/user-guide/features/computer-use.md) · [tools](https://raw.githubusercontent.com/NousResearch/hermes-agent/main/website/docs/user-guide/features/tools.md) · [toolsets-reference](https://raw.githubusercontent.com/NousResearch/hermes-agent/main/website/docs/reference/toolsets-reference.md) · [mcp](https://raw.githubusercontent.com/NousResearch/hermes-agent/main/website/docs/user-guide/features/mcp.md) · [cron](https://raw.githubusercontent.com/NousResearch/hermes-agent/main/website/docs/user-guide/features/cron.md) · [heartbeat](https://raw.githubusercontent.com/NousResearch/hermes-agent/main/website/docs/user-guide/features/heartbeat.md) · [memory](https://raw.githubusercontent.com/NousResearch/hermes-agent/main/website/docs/user-guide/features/memory.md) · [memory-providers](https://raw.githubusercontent.com/NousResearch/hermes-agent/main/website/docs/user-guide/features/memory-providers.md) · [curator](https://raw.githubusercontent.com/NousResearch/hermes-agent/main/website/docs/user-guide/features/curator.md) · [skills](https://raw.githubusercontent.com/NousResearch/hermes-agent/main/website/docs/user-guide/features/skills.md) · [personality](https://raw.githubusercontent.com/NousResearch/hermes-agent/main/website/docs/user-guide/features/personality.md) · [hooks](https://raw.githubusercontent.com/NousResearch/hermes-agent/main/website/docs/user-guide/features/hooks.md) · [code-execution](https://raw.githubusercontent.com/NousResearch/hermes-agent/main/website/docs/user-guide/features/code-execution.md) · [goals](https://raw.githubusercontent.com/NousResearch/hermes-agent/main/website/docs/user-guide/features/goals.md) · [configuring-models](https://raw.githubusercontent.com/NousResearch/hermes-agent/main/website/docs/user-guide/configuring-models.md)
- 仓库：[pyproject.toml](https://raw.githubusercontent.com/NousResearch/hermes-agent/main/pyproject.toml) · [hermes_state.py](https://raw.githubusercontent.com/NousResearch/hermes-agent/main/hermes_state.py) · [发布页](https://github.com/NousResearch/hermes-agent/releases) · [persistence 目录](https://github.com/NousResearch/hermes-agent/tree/main/persistence)
- 安全：[CVE-2026-9353 / GHSA-238w-f66p-w349](https://github.com/advisories/GHSA-238w-f66p-w349) · [CVE-2026-9366 / GHSA-pgp4-xr4j-h5cg](https://github.com/advisories/GHSA-pgp4-xr4j-h5cg) · [CVE-2026-18993 / GHSA-4992-66px-gwh3](https://github.com/advisories/GHSA-4992-66px-gwh3) · [CVE-2026-10220](https://app.opencve.io/cve/CVE-2026-10220) · [安全审计 issue #7826](https://github.com/NousResearch/hermes-agent/issues/7826)
- 同系列：`docs/research/01-同类项目调研.md`（A 节：MXC 进程容器、`networkProxy`、`ui.*`）、`02-重复性与差异化分析.md`
