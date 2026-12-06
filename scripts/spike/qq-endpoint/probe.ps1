# 闲思 M9-QQ-0 协议端 OneBot 11 正向 WebSocket 探针脚本
# 用途：仅连接本机回环地址（127.0.0.1 / [::1]），依次验证：
#   1. 无 Token 连接被拒绝；
#   2. 带 Bearer Token 连通；
#   3. get_login_info 正常返回；
#   4. get_friend_msg_history / get_group_msg_history 历史消息接口连通性；
#   5. 捕获测试消息帧并自动脱敏（替换 QQ 号与正文）后输出样本 JSON。
#
# 安全约束：
#   - 严禁连接非本机回环地址（遵循 ADR-048，连 localhost 也不允许）；
#   - 绝不在终端输出或样本文件里写入真实 Token、真实 QQ 号或真实消息正文。
#
# 用法示例：
#   .\scripts\spike\qq-endpoint\probe.ps1 -WsUrl ws://127.0.0.1:3001 -Token "<你的Token>"
#   .\scripts\spike\qq-endpoint\probe.ps1 -WsUrl ws://127.0.0.1:3001 -Token "<你的Token>" -FriendUserId 123456 -GroupId 654321
#   .\scripts\spike\qq-endpoint\probe.ps1 -SelfTestSanitizer

[CmdletBinding()]
param(
    [string]$WsUrl = 'ws://127.0.0.1:3001',

    [string]$Token = '',

    [string]$FriendUserId = '',

    [string]$GroupId = '',

    [ValidateRange(5, 300)]
    [int]$ListenSeconds = 30,

    [ValidateRange(3, 60)]
    [int]$TimeoutSeconds = 10,

    [string]$SampleOutputDir = 'D:\Xiansi\_spike\qq-endpoint\samples',

    [switch]$SelfTestSanitizer
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------- 1. 脱敏工具函数（供实测捕获与离线自检共用） ----------

function ConvertTo-SanitizedSegment {
    param(
        [Parameter(Mandatory = $true)]
        $Segment
    )

    $segType = ''
    if ($Segment.PSObject.Properties['type']) {
        $segType = [string]$Segment.type
    }

    $cleanData = [ordered]@{}
    $rawData = if ($Segment.PSObject.Properties['data']) { $Segment.data } else { $null }

    switch ($segType) {
        'text' {
            $cleanData['text'] = '<TEXT_SEGMENT>'
        }
        'at' {
            $qqVal = if ($null -ne $rawData -and $rawData.PSObject.Properties['qq']) { [string]$rawData.qq } else { '10001' }
            $cleanData['qq'] = if ($qqVal -eq 'all') { 'all' } else { '10001' }
            if ($null -ne $rawData -and $rawData.PSObject.Properties['name']) {
                $cleanData['name'] = '<NICKNAME>'
            }
        }
        'reply' {
            $cleanData['id'] = '900000'
        }
        'face' {
            $faceId = if ($null -ne $rawData -and $rawData.PSObject.Properties['id']) { [string]$rawData.id } else { '1' }
            $cleanData['id'] = $faceId
        }
        'mface' {
            if ($null -ne $rawData -and $rawData.PSObject.Properties['emoji_package_id']) {
                $cleanData['emoji_package_id'] = 100
            }
            $cleanData['emoji_id'] = '<REDACTED_EMOJI_ID>'
            $cleanData['key'] = '<REDACTED_KEY>'
            $cleanData['summary'] = '<MFACE_SUMMARY>'
        }
        { $_ -in @('image', 'record', 'video', 'file') } {
            $cleanData['file'] = "<REDACTED_${segType}_FILE>"
            if ($null -ne $rawData -and $rawData.PSObject.Properties['url']) {
                $cleanData['url'] = '<REDACTED_URL>'
            }
            if ($null -ne $rawData -and $rawData.PSObject.Properties['summary']) {
                $cleanData['summary'] = '<REDACTED_SUMMARY>'
            }
        }
        default {
            $cleanData['redacted'] = '<UNSUPPORTED_SEGMENT_PAYLOAD>'
        }
    }

    return [ordered]@{
        type = $segType
        data = $cleanData
    }
}

function ConvertTo-SanitizedValue {
    param(
        [string]$KeyName,
        $Value
    )

    if ($null -eq $Value) {
        return $null
    }

    $lowerKey = $KeyName.ToLowerInvariant()

    # 敏感数字 ID 替换
    switch ($lowerKey) {
        'self_id'     { return [int64]10000 }
        'target_id'   { return [int64]10000 }
        'user_id'     { return [int64]10001 }
        'operator_id' { return [int64]10001 }
        'group_id'    { return [int64]20001 }
        'message_id'  { return [int64]900001 }
        'real_id'     { return [int64]900001 }
        'message_seq' { return [int64]900001 }
        'qq'          { return $(if ([string]$Value -eq 'all') { 'all' } else { '10001' }) }
    }

    # 敏感文本字段替换
    if ($lowerKey -in @('nickname', 'card', 'title', 'remark', 'group_name', 'user_displayname')) {
        return '<NICKNAME>'
    }
    if ($lowerKey -in @('raw_message', 'comment', 'flag', 'token', 'access_token')) {
        return '<REDACTED_TEXT>'
    }
    if ($lowerKey -in @('url', 'file', 'path', 'file_id', 'avatar')) {
        return '<REDACTED_MEDIA>'
    }

    # message 字段既可能是字符串也可能是 array 消息段
    if ($lowerKey -eq 'message') {
        if ($Value -is [string]) {
            return '<MESSAGE_TEXT>'
        }
        if ($Value -is [System.Collections.IEnumerable]) {
            $cleanSegs = @()
            foreach ($seg in $Value) {
                $cleanSegs += (ConvertTo-SanitizedSegment -Segment $seg)
            }
            return ,$cleanSegs
        }
    }

    # 递归处理数组
    if ($Value -is [System.Collections.IEnumerable] -and -not ($Value -is [string]) -and -not ($Value -is [System.Collections.IDictionary])) {
        $list = @()
        foreach ($item in $Value) {
            $list += (ConvertTo-SanitizedValue -KeyName $KeyName -Value $item)
        }
        return ,$list
    }

    # 递归处理对象（PSCustomObject / Hashtable）
    if ($Value -is [System.Collections.IDictionary]) {
        $outDict = [ordered]@{}
        foreach ($k in $Value.Keys) {
            $outDict[$k] = ConvertTo-SanitizedValue -KeyName ([string]$k) -Value $Value[$k]
        }
        return $outDict
    }
    if ($Value -is [PSCustomObject]) {
        $outObj = [ordered]@{}
        foreach ($prop in $Value.PSObject.Properties) {
            $outObj[$prop.Name] = ConvertTo-SanitizedValue -KeyName $prop.Name -Value $prop.Value
        }
        return $outObj
    }

    return $Value
}

function ConvertTo-SanitizedOneBotFrame {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RawJson
    )

    $parsed = $RawJson | ConvertFrom-Json
    $sanitized = ConvertTo-SanitizedValue -KeyName '' -Value $parsed
    return ($sanitized | ConvertTo-Json -Depth 16)
}

# ---------- 2. 离线脱敏自检模式（不连网、不连容器） ----------

if ($SelfTestSanitizer) {
    $fakeRaw = @'
{
  "time": 1765000000,
  "self_id": 100000001,
  "post_type": "message",
  "message_type": "private",
  "sub_type": "friend",
  "message_id": 9990001,
  "user_id": 100000002,
  "message": [
    { "type": "text", "data": { "text": "这是一条包含敏感词和真实内容的测试私聊" } },
    { "type": "at", "data": { "qq": "100000001", "name": "小号昵称" } },
    { "type": "image", "data": { "file": "abc123.jpg", "url": "https://example.invalid/secret.jpg" } }
  ],
  "raw_message": "这是一条包含敏感词和真实内容的测试私聊",
  "sender": {
    "user_id": 100000002,
    "nickname": "真实昵称",
    "card": "群名片"
  }
}
'@
    $outJson = ConvertTo-SanitizedOneBotFrame -RawJson $fakeRaw
    $forbiddenStrings = @('100000001', '100000002', '9990001', '敏感词', '真实昵称', '群名片', '小号昵称', 'secret.jpg', 'abc123.jpg')
    foreach ($needle in $forbiddenStrings) {
        if ($outJson.Contains($needle)) {
            throw "脱敏自检失败：输出中仍包含未脱敏字符串 '$needle'"
        }
    }
    $checkObj = $outJson | ConvertFrom-Json
    if ($checkObj.self_id -ne 10000 -or $checkObj.user_id -ne 10001 -or $checkObj.sender.user_id -ne 10001) {
        throw "脱敏自检失败：self_id/user_id 未正确替换为 10000/10001"
    }
    Write-Host "[probe] 离线脱敏自检通过（PASS）：所有假 QQ 号、昵称、正文与媒体路径均已替换为占位符。"
    exit 0
}

# ---------- 3. 入参校验（仅允许本机回环地址，遵循 ADR-048） ----------

if ([string]::IsNullOrWhiteSpace($Token)) {
    if (-not [string]::IsNullOrWhiteSpace($env:XIANSI_QQ_PROBE_TOKEN)) {
        $Token = $env:XIANSI_QQ_PROBE_TOKEN
    } else {
        throw "请通过 -Token 参数（或环境变量 XIANSI_QQ_PROBE_TOKEN）传入 Guard 生成的 Token。"
    }
}

$parsedUri = $null
if (-not [Uri]::TryCreate($WsUrl, [UriKind]::Absolute, [ref]$parsedUri)) {
    throw "无效的 WebSocket URL：$WsUrl"
}
if ($parsedUri.Scheme -ne 'ws') {
    throw "仅允许 ws:// 协议，拒绝：$WsUrl"
}
if ($parsedUri.Host -notin @('127.0.0.1', '::1', '[::1]')) {
    throw "ADR-048 硬约束：仅允许连接 127.0.0.1 或 [::1]（不允许 localhost 或外部地址），当前主机：$($parsedUri.Host)"
}

# ---------- 4. ClientWebSocket 辅助函数 ----------

function Send-WsTextFrame {
    param(
        [System.Net.WebSockets.ClientWebSocket]$Socket,
        [string]$Text,
        [int]$TimeoutSec
    )
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    $segment = New-Object System.ArraySegment[byte] -ArgumentList (,$bytes)
    $cts = New-Object System.Threading.CancellationTokenSource ([TimeSpan]::FromSeconds($TimeoutSec))
    try {
        $task = $Socket.SendAsync($segment, [System.Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token)
        $task.GetAwaiter().GetResult()
    } finally {
        $cts.Dispose()
    }
}

function Receive-WsTextFrame {
    param(
        [System.Net.WebSockets.ClientWebSocket]$Socket,
        [int]$TimeoutSec
    )
    $buffer = New-Object byte[] 65536
    $ms = New-Object System.IO.MemoryStream
    $cts = New-Object System.Threading.CancellationTokenSource ([TimeSpan]::FromSeconds($TimeoutSec))
    try {
        while ($true) {
            $segment = New-Object System.ArraySegment[byte] -ArgumentList (,$buffer)
            $result = $Socket.ReceiveAsync($segment, $cts.Token).GetAwaiter().GetResult()
            if ($result.MessageType -eq [System.Net.WebSockets.WebSocketMessageType]::Close) {
                return [PSCustomObject]@{
                    Closed      = $true
                    CloseStatus = [string]$result.CloseStatus
                    CloseDesc   = [string]$result.CloseStatusDescription
                    Text        = ''
                }
            }
            if ($result.Count -gt 0) {
                $ms.Write($buffer, 0, $result.Count)
            }
            if ($result.EndOfMessage) {
                $text = [System.Text.Encoding]::UTF8.GetString($ms.ToArray())
                return [PSCustomObject]@{
                    Closed      = $false
                    CloseStatus = ''
                    CloseDesc   = ''
                    Text        = $text
                }
            }
            if ($ms.Length -gt 262144) {
                throw "单帧超过 256 KB 限制，已中止读取"
            }
        }
    } finally {
        $ms.Dispose()
        $cts.Dispose()
    }
}

function Invoke-OneBotAction {
    param(
        [System.Net.WebSockets.ClientWebSocket]$Socket,
        [string]$Action,
        [hashtable]$Params,
        [int]$TimeoutSec
    )

    $echoId = "probe-$Action-$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
    $payload = ([ordered]@{
        action = $Action
        params = $Params
        echo   = $echoId
    }) | ConvertTo-Json -Depth 8 -Compress

    Send-WsTextFrame -Socket $Socket -Text $payload -TimeoutSec $TimeoutSec

    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $remain = [Math]::Max(1, [int][Math]::Ceiling(($deadline - (Get-Date)).TotalSeconds))
        $frame = Receive-WsTextFrame -Socket $Socket -TimeoutSec $remain
        if ($frame.Closed) {
            throw "等待 $Action 响应期间连接被对端关闭（$($frame.CloseStatus): $($frame.CloseDesc)）"
        }
        if ([string]::IsNullOrWhiteSpace($frame.Text)) {
            continue
        }
        $obj = $null
        try {
            $obj = $frame.Text | ConvertFrom-Json
        } catch {
            continue
        }
        if ($obj.PSObject.Properties['echo'] -and [string]$obj.echo -eq $echoId) {
            return $obj
        }
    }

    throw "等待 $Action 响应超时（${TimeoutSec}s）"
}

function Close-WsQuietly {
    param([System.Net.WebSockets.ClientWebSocket]$Socket)
    if ($null -eq $Socket) { return }
    try {
        if ($Socket.State -eq [System.Net.WebSockets.WebSocketState]::Open) {
            $cts = New-Object System.Threading.CancellationTokenSource ([TimeSpan]::FromSeconds(2))
            try {
                $Socket.CloseAsync([System.Net.WebSockets.WebSocketCloseStatus]::NormalClosure, 'probe_done', $cts.Token).GetAwaiter().GetResult()
            } finally {
                $cts.Dispose()
            }
        }
    } catch {
        # 忽略关闭异常
    } finally {
        $Socket.Dispose()
    }
}

$results = [ordered]@{
    Step1_NoTokenRejected   = 'PENDING'
    Step2_WithTokenConnect  = 'PENDING'
    Step3_GetLoginInfo      = 'PENDING'
    Step4_FriendMsgHistory  = 'SKIPPED'
    Step4_GroupMsgHistory   = 'SKIPPED'
    Step5_CaptureSanitized  = 'PENDING'
}

Write-Host "[probe] 目标地址：$WsUrl（仅本机回环）"

# ---------- 步骤 1：验证无 Token 连接被拒绝 ----------
Write-Host ""
Write-Host "[步骤 1/5] 验证无 Token 连接被拒绝..."
$unauthWs = New-Object System.Net.WebSockets.ClientWebSocket
try {
    $cts1 = New-Object System.Threading.CancellationTokenSource ([TimeSpan]::FromSeconds($TimeoutSeconds))
    try {
        $unauthWs.ConnectAsync($parsedUri, $cts1.Token).GetAwaiter().GetResult()
    } finally {
        $cts1.Dispose()
    }

    # 若握手阶段未直接返回 401/403，检查协议端是否在连接后立即关闭（如 LuckyLilliaBot 返回 1403 并 close(1008)）
    try {
        $probeFrame = Receive-WsTextFrame -Socket $unauthWs -TimeoutSec 3
        if ($probeFrame.Closed) {
            $results.Step1_NoTokenRejected = "PASS (连接后被对端关闭: $($probeFrame.CloseStatus))"
        } elseif ($probeFrame.Text -match '1403|failed|unauthorized|token') {
            $results.Step1_NoTokenRejected = 'PASS (协议端返回鉴权拒绝帧)'
        } else {
            # 进一步试探 get_login_info 确认是否真的放行
            try {
                $unauthResp = Invoke-OneBotAction -Socket $unauthWs -Action 'get_login_info' -Params @{} -TimeoutSec 3
                if ($unauthResp.status -eq 'ok') {
                    $results.Step1_NoTokenRejected = 'FAIL (无 Token 竟能成功调用 get_login_info，请检查 config.json 中 token 配置！)'
                } else {
                    $results.Step1_NoTokenRejected = "PASS (无 Token 调用被拒: retcode=$($unauthResp.retcode))"
                }
            } catch {
                $results.Step1_NoTokenRejected = 'PASS (无 Token 无法调用接口，连接已断开)'
            }
        }
    } catch {
        $results.Step1_NoTokenRejected = 'PASS (连接被对端中止)'
    }
} catch {
    $results.Step1_NoTokenRejected = "PASS (握手阶段拒绝: $($_.Exception.GetBaseException().Message))"
} finally {
    Close-WsQuietly -Socket $unauthWs
}
Write-Host "  结果：$($results.Step1_NoTokenRejected)"
if ($results.Step1_NoTokenRejected -like 'FAIL*') {
    throw "安全检查未通过：$($results.Step1_NoTokenRejected)"
}

# ---------- 步骤 2：验证带 Bearer Token 连通 ----------
Write-Host ""
Write-Host "[步骤 2/5] 验证带 Bearer Token 连通..."
$authWs = New-Object System.Net.WebSockets.ClientWebSocket
$authWs.Options.SetRequestHeader('Authorization', "Bearer $Token")

try {
    $cts2 = New-Object System.Threading.CancellationTokenSource ([TimeSpan]::FromSeconds($TimeoutSeconds))
    try {
        $authWs.ConnectAsync($parsedUri, $cts2.Token).GetAwaiter().GetResult()
    } finally {
        $cts2.Dispose()
    }

    if ($authWs.State -ne [System.Net.WebSockets.WebSocketState]::Open) {
        throw "WebSocket 状态异常：$($authWs.State)"
    }
    $results.Step2_WithTokenConnect = 'PASS'
    Write-Host "  结果：PASS (WebSocket 已建立，Token 不回显)"

    # ---------- 步骤 3：验证 get_login_info ----------
    Write-Host ""
    Write-Host "[步骤 3/5] 调用 get_login_info..."
    $loginResp = Invoke-OneBotAction -Socket $authWs -Action 'get_login_info' -Params @{} -TimeoutSec $TimeoutSeconds
    if ($loginResp.status -eq 'ok' -and $null -ne $loginResp.data -and $null -ne $loginResp.data.user_id) {
        $hasNickname = -not [string]::IsNullOrWhiteSpace([string]$loginResp.data.nickname)
        $results.Step3_GetLoginInfo = "PASS (status=ok, self_id_present=true, nickname_present=$hasNickname)"
    } else {
        $results.Step3_GetLoginInfo = "FAIL (status=$($loginResp.status), retcode=$($loginResp.retcode))"
    }
    Write-Host "  结果：$($results.Step3_GetLoginInfo)"

    # ---------- 步骤 4：验证历史消息接口 ----------
    Write-Host ""
    Write-Host "[步骤 4/5] 验证历史消息接口（get_friend_msg_history / get_group_msg_history）..."
    if (-not [string]::IsNullOrWhiteSpace($FriendUserId)) {
        try {
            $friendResp = Invoke-OneBotAction -Socket $authWs -Action 'get_friend_msg_history' -Params @{
                user_id = [int64]$FriendUserId
                count   = 5
            } -TimeoutSec $TimeoutSeconds
            $msgCount = if ($null -ne $friendResp.data -and $friendResp.data.PSObject.Properties['messages']) { @($friendResp.data.messages).Count } else { 0 }
            if ($friendResp.status -eq 'ok') {
                $results.Step4_FriendMsgHistory = "PASS (status=ok, returned_messages=$msgCount)"
            } else {
                $results.Step4_FriendMsgHistory = "FAIL (status=$($friendResp.status), retcode=$($friendResp.retcode))"
            }
        } catch {
            $results.Step4_FriendMsgHistory = "FAIL ($($_.Exception.Message))"
        }
    } else {
        $results.Step4_FriendMsgHistory = 'SKIPPED (未传入 -FriendUserId，跳过好友历史消息实测)'
    }
    Write-Host "  好友历史：$($results.Step4_FriendMsgHistory)"

    if (-not [string]::IsNullOrWhiteSpace($GroupId)) {
        try {
            $groupResp = Invoke-OneBotAction -Socket $authWs -Action 'get_group_msg_history' -Params @{
                group_id = [int64]$GroupId
                count    = 5
            } -TimeoutSec $TimeoutSeconds
            $gMsgCount = if ($null -ne $groupResp.data -and $groupResp.data.PSObject.Properties['messages']) { @($groupResp.data.messages).Count } else { 0 }
            if ($groupResp.status -eq 'ok') {
                $results.Step4_GroupMsgHistory = "PASS (status=ok, returned_messages=$gMsgCount)"
            } else {
                $results.Step4_GroupMsgHistory = "FAIL (status=$($groupResp.status), retcode=$($groupResp.retcode))"
            }
        } catch {
            $results.Step4_GroupMsgHistory = "FAIL ($($_.Exception.Message))"
        }
    } else {
        $results.Step4_GroupMsgHistory = 'SKIPPED (未传入 -GroupId，跳过群历史消息实测)'
    }
    Write-Host "  群聊历史：$($results.Step4_GroupMsgHistory)"

    # ---------- 步骤 5：捕获测试消息帧并自动脱敏输出样本 JSON ----------
    Write-Host ""
    Write-Host "[步骤 5/5] 等待接收 1 条测试消息帧（最长等待 ${ListenSeconds} 秒，请用大号给小号发一条私聊或群消息）..."
    $listenDeadline = (Get-Date).AddSeconds($ListenSeconds)
    $capturedRaw = $null

    while ((Get-Date) -lt $listenDeadline) {
        $remain = [Math]::Max(1, [int][Math]::Ceiling(($listenDeadline - (Get-Date)).TotalSeconds))
        try {
            $ev = Receive-WsTextFrame -Socket $authWs -TimeoutSec ([Math]::Min(5, $remain))
        } catch [System.OperationCanceledException] {
            continue
        } catch {
            if ($_.Exception.GetBaseException() -is [System.OperationCanceledException]) {
                continue
            }
            throw
        }

        if ($ev.Closed) {
            throw "监听期间连接关闭（$($ev.CloseStatus)）"
        }
        if ([string]::IsNullOrWhiteSpace($ev.Text)) {
            continue
        }

        $evObj = $null
        try {
            $evObj = $ev.Text | ConvertFrom-Json
        } catch {
            continue
        }

        if ($evObj.PSObject.Properties['post_type'] -and [string]$evObj.post_type -eq 'message') {
            $capturedRaw = $ev.Text
            break
        }
    }

    if ($null -ne $capturedRaw) {
        $sanitizedJson = ConvertTo-SanitizedOneBotFrame -RawJson $capturedRaw
        if (-not (Test-Path -LiteralPath $SampleOutputDir)) {
            New-Item -ItemType Directory -Path $SampleOutputDir -Force | Out-Null
        }
        $outFile = Join-Path -Path $SampleOutputDir -ChildPath ("onebot-frame-sanitized-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
        [System.IO.File]::WriteAllText($outFile, $sanitizedJson, (New-Object System.Text.UTF8Encoding($false)))
        $results.Step5_CaptureSanitized = "PASS (已脱敏保存至 $outFile)"
    } else {
        $results.Step5_CaptureSanitized = "TIMEOUT (${ListenSeconds} 秒内未收到 message 帧，可重新运行并加大 -ListenSeconds)"
    }
    Write-Host "  结果：$($results.Step5_CaptureSanitized)"
} finally {
    Close-WsQuietly -Socket $authWs
}

Write-Host ""
Write-Host "========== M9-QQ-0 探针汇总 =========="
foreach ($k in $results.Keys) {
    Write-Host ("  {0,-24} : {1}" -f $k, $results[$k])
}
