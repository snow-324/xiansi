/**
 * QQ OneBot 11 正向 WebSocket 地址校验（ADR-048 第 3 节）：
 * 仅允许 `ws://127.0.0.1:<port>` 与 `ws://[::1]:<port>`，
 * 严禁 `localhost`（防 hosts 劫持）、非回环 IP、0.0.0.0、`wss://`、缺省端口、userinfo 与 `#` 片段。
 */
export function validateQqWsUrl(raw: string): string | null {
  const s = raw.trim();
  if (!s) return '请填写本机 OneBot WebSocket 地址（例如 ws://127.0.0.1:3001）';
  if (s.length > 512) return '地址长度不能超过 512 字符';
  if (s !== raw) return '地址前后不能包含空白字符';
  if (/[\u0000-\u001F\u007F]/.test(s)) return '地址不能包含控制字符';

  if (/^wss:/i.test(s)) {
    return '仅允许明文本机回环 ws://（不支持 wss://）';
  }
  if (!/^ws:\/\//i.test(s)) {
    return '协议必须是 ws://（例如 ws://127.0.0.1:3001）';
  }

  let parsed: URL;
  try {
    parsed = new URL(s);
  } catch {
    return 'WebSocket 地址格式无效';
  }

  if (parsed.protocol !== 'ws:') {
    return '协议必须是 ws://';
  }
  if (parsed.username || parsed.password || parsed.hash) {
    return '地址不能包含用户名、密码或 # 片段';
  }

  const host = parsed.hostname;
  if (host.toLowerCase() === 'localhost') {
    return '禁止使用 localhost（防 hosts 劫持），请改用 127.0.0.1 或 [::1]';
  }
  if (host !== '127.0.0.1' && host !== '[::1]') {
    return '仅允许本机回环 IP（127.0.0.1 或 [::1]），禁止连接外部或局域网地址';
  }

  if (!/^ws:\/\/(?:127\.0\.0\.1|\[::1\]):/i.test(s)) {
    return '地址必须以 ws://127.0.0.1:<端口> 或 ws://[::1]:<端口> 开头';
  }

  if (!parsed.port) {
    return '必须显式指定端口号（1–65535，且不能省略）';
  }
  const port = Number(parsed.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return '端口号必须在 1–65535 之间';
  }

  return null;
}
