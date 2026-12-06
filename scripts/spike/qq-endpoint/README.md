# 闲思 M9-QQ-0：QQ 协议端（LuckyLilliaBot）搭建与实测操作指南

本目录存放阶段 B / 阶段 C 实测所需的容器编排、配置模板、连通性探针和资源采样脚本。
协议端锁定官方镜像 `linyuchen/llbot@sha256:395c1802806fcbfb7c7b272d570f4903b97d7f2c0a6bd2a717b968e3d8761b57`（`v9.0.11`，`linux/amd64` 约 63.7 MB），仅监听本机回环 `127.0.0.1:3001`，默认关闭 WebUI，内存上限 768 MB、CPU 1 核、0 显存。

> **安全提醒**：
> - 绝不要把填有真实 Token 的 `config.json` 提交到 Git 仓库；
> - 绝不要触碰旧环境 `D:\缓存\AstBot`；
> - 扫码登录与反作弊游戏实测均由你本人亲手操作。

---

## 一、前置准备（首次执行）

确认你已完成 `docs/research/12-QQ协议端实测.md` 第四节中的安装清单：
1. WSL2 + `Ubuntu-24.04` 已就绪；
2. Docker Desktop for Windows 已启动（WSL 2 后端，数据盘放 D 盘）；
3. 创建宿主机数据目录与采样输出目录（普通 PowerShell 即可，无需管理员）：

```powershell
New-Item -ItemType Directory -Path 'D:\Xiansi\connectors\qq\data' -Force | Out-Null
New-Item -ItemType Directory -Path 'D:\Xiansi\_spike\qq-endpoint\samples' -Force | Out-Null
```

---

## 二、复制配置并填入 Guard 生成的 Token

1. 把配置模板复制到持久化数据目录：

```powershell
Copy-Item -Path '.\scripts\spike\qq-endpoint\config.template.json' `
          -Destination 'D:\Xiansi\connectors\qq\data\config.json'
```

2. 在闲思 Guard 生成 32 字节强随机 Token（控制面方法 `qq.channel.generate_token()`，或在阶段 B 独立测试时先用下面命令生成一个临时 32 字节随机十六进制串，后续正式接入时再替换为 Guard 生成的 Token）：

```powershell
# 仅用于阶段 B/C 独立探针的临时随机 Token（32 字节 = 64 位十六进制）
$bytes = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
($bytes | ForEach-Object { $_.ToString('x2') }) -join ''
```

3. 用记事本或编辑器打开 `D:\Xiansi\connectors\qq\data\config.json`，把里面的 `"<TOKEN>"` 替换为你刚生成的 Token，保存关闭。
   - 确认 `"webui": { "enable": false }`、`"milky": { "enable": false }`、`"satori": { "enable": false }`、`"logLevel": "warn"` 未被改动。

---

## 三、拉取镜像并启动容器

> **下载提示**：首次执行 `up -d` 会从 Docker Hub 拉取锁定 Digest 的镜像 `linyuchen/llbot@sha256:395c1802806fcbfb7c7b272d570f4903b97d7f2c0a6bd2a717b968e3d8761b57`（`linux/amd64` 压缩约 63.7 MB）。确认同意后再执行：

```powershell
docker compose -f .\scripts\spike\qq-endpoint\docker-compose.yml up -d
```

查看容器是否正常运行：

```powershell
docker ps --filter "name=xiansi-qq-endpoint"
```

---

## 四、小号扫码登录并验证重启免扫码

1. 查看容器日志里的登录二维码：

```powershell
docker logs -f xiansi-qq-endpoint
```

2. 用你的 **QQ 小号** 手机端扫码确认登录。看到登录成功日志后按 `Ctrl+C` 退出日志跟踪。
3. 验证设备指纹与登录态已持久化到 `D:\Xiansi\connectors\qq\data`（重启容器后不需要重新扫码）：

```powershell
docker compose -f .\scripts\spike\qq-endpoint\docker-compose.yml restart
docker logs --tail 50 xiansi-qq-endpoint
```

---

## 五、运行连通性与脱敏探针（`probe.ps1`）

将你的 Token 暂存到当前 PowerShell 会话变量（不会写入磁盘），运行探针：

```powershell
$token = Read-Host -Prompt '粘贴你的 OneBot Token' -AsSecureString
$plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($token))

# 基础验证（步骤 1-3 + 等待 30 秒捕获一条测试消息并自动脱敏）
.\scripts\spike\qq-endpoint\probe.ps1 -WsUrl ws://127.0.0.1:3001 -Token $plain

# 如需同时验证好友/群聊历史消息接口，传入测试好友 QQ 号与测试群号：
# .\scripts\spike\qq-endpoint\probe.ps1 -WsUrl ws://127.0.0.1:3001 -Token $plain -FriendUserId <大号QQ> -GroupId <测试群号>

# 用完立即清理内存变量
Remove-Variable plain, token -ErrorAction SilentlyContinue
```

- 看到 `[步骤 5/5] 等待接收 1 条测试消息帧` 时，用你的大号给小号发一条测试私聊消息（或测试群消息）。
- 探针会自动把 QQ 号替换为 `10000`/`10001`、群号替换为 `20001`、昵称与正文替换为占位符，并保存样本 JSON 到 `D:\Xiansi\_spike\qq-endpoint\samples\onebot-frame-sanitized-*.json`。
- 离线自检脱敏逻辑（无需启动容器）：

```powershell
.\scripts\spike\qq-endpoint\probe.ps1 -SelfTestSanitizer
```

---

## 六、游戏与常驻实测采样（`sample.ps1`）

在阶段 C（C1 空闲常驻、C2 收发高峰、C3/C4 游戏共存）期间，新开一个普通 PowerShell 窗口运行只读采样脚本（每 5 秒写一行 CSV 到 `D:\Xiansi\_spike\qq-endpoint\samples\`）：

```powershell
# C1 空闲常驻 2 小时
.\scripts\spike\qq-endpoint\sample.ps1 -Label c1-idle -DurationMinutes 120

# C3/C4 打游戏期间持续采样（打完回到此窗口按 Ctrl+C，或在 samples 目录新建 STOP 文件结束）
.\scripts\spike\qq-endpoint\sample.ps1 -Label c3-game

# 单次采点自检（只采 1 条即退出）
.\scripts\spike\qq-endpoint\sample.ps1 -Label smoke -Once
```

---

## 七、停止与清理

- **仅停止容器（保留 `D:\Xiansi\connectors\qq\data` 里的登录态和配置）**：

```powershell
docker compose -f .\scripts\spike\qq-endpoint\docker-compose.yml down
```

- **彻底清理（连同本地镜像与本次实测采样一并移除，仅在放弃该方案时执行）**：

```powershell
docker compose -f .\scripts\spike\qq-endpoint\docker-compose.yml down
docker rmi linyuchen/llbot@sha256:395c1802806fcbfb7c7b272d570f4903b97d7f2c0a6bd2a717b968e3d8761b57
# 如需删除持久化登录态与采样文件，请手动删除 D:\Xiansi\connectors\qq\data 与 D:\Xiansi\_spike\qq-endpoint\samples
```
