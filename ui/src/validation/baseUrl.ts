/**
 * 模型接口地址规则（M4 收尾简报「对接契约」第 3 条；总方案第 21 节第 52 条），
 * 适用于 `models.set`（大脑三档）和 `reviewer.set`（审查模型）：
 *   - 只允许 `https`；
 *   - `http` 只允许本机回环地址：`127.0.0.1`、`::1`（写作 `[::1]`）、`localhost`；
 *   - 其他协议一律拒绝。
 *
 * 控制台表单、Shell 校验、Core / Guard 写入三处各自检查，这里是控制台这一处。
 * 故意按**原文**判断主机名，而不是用浏览器 `URL` 规范化之后的结果：
 * 浏览器会把 `http://127.1/`、`http://0x7f000001/` 规范化成 `127.0.0.1`，而 C# 一侧未必这样解析，
 * 两边理解不一致就是漏洞，所以这些写法一律拒绝。另外：
 *   - 不允许 `user:pass@`（Key 不该写进地址，也防 `http://localhost@evil.example/` 这种障眼法）；
 *   - 不允许 `#片段`（与 Guard `reviewer.set` 一致）；
 *   - 不允许反斜杠、空白和控制字符；长度 1..2048（与 Guard 一致）。
 */

export const BASE_URL_MAX_LENGTH = 2048;

/** `http` 允许的回环主机（原文比较，大小写不敏感）。 */
export const LOOPBACK_HOSTS: readonly string[] = ['127.0.0.1', '[::1]', 'localhost'];

export type BaseUrlProblem =
  | 'empty'
  | 'too_long'
  | 'bad_chars'
  | 'scheme'
  | 'malformed'
  | 'userinfo'
  | 'fragment'
  | 'http_not_loopback';

export type BaseUrlCheck = { ok: true; value: string } | { ok: false; problem: BaseUrlProblem; message: string };

const MESSAGES: Record<BaseUrlProblem, string> = {
  empty: '请填写 Base URL',
  too_long: `Base URL 不能超过 ${BASE_URL_MAX_LENGTH} 个字符`,
  bad_chars: 'Base URL 里不能有空白、反斜杠或控制字符',
  scheme: '只允许 https://（本机回环地址可以用 http://）',
  malformed: 'Base URL 格式不正确',
  userinfo: 'Base URL 里不能带用户名或密码（xxx@）',
  fragment: 'Base URL 里不能带 #片段',
  http_not_loopback: 'http:// 只允许本机回环地址（127.0.0.1、[::1]、localhost），其他地址请用 https://，否则 Key 会明文出网',
};

function fail(problem: BaseUrlProblem): BaseUrlCheck {
  return { ok: false, problem, message: MESSAGES[problem] };
}

/** 检查一个 Base URL。输入会先去掉首尾空白；`value` 是去掉空白后的原文（不做规范化）。 */
export function checkBaseUrl(input: string): BaseUrlCheck {
  const value = input.trim();
  if (value.length === 0) return fail('empty');
  if (value.length > BASE_URL_MAX_LENGTH) return fail('too_long');
  // 空白、反斜杠、C0/C1 控制字符、双向控制符与零宽字符
  if (/[\s\\\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/u.test(value)) return fail('bad_chars');

  const m = /^(https?):\/\/([^/?#]*)(.*)$/i.exec(value);
  if (!m) return fail('scheme');
  const scheme = m[1]!.toLowerCase();
  const authority = m[2]!;
  const rest = m[3]!;

  if (authority.includes('@')) return fail('userinfo');
  if (rest.includes('#')) return fail('fragment');

  const hp = /^(\[[0-9A-Fa-f:.]+\]|[^:[\]]+)(?::(\d{1,5}))?$/.exec(authority);
  if (!hp) return fail('malformed');
  const host = hp[1]!.toLowerCase();
  const port = hp[2];
  if (port !== undefined) {
    const n = Number(port);
    if (n < 1 || n > 65535) return fail('malformed');
  }

  // 再交给 URL 解析一遍，确认是合法地址（只用来判断合法性，不用它规范化后的主机名）
  try {
    const u = new URL(value);
    if (!u.hostname) return fail('malformed');
  } catch {
    return fail('malformed');
  }

  if (scheme === 'http' && !LOOPBACK_HOSTS.includes(host)) return fail('http_not_loopback');
  return { ok: true, value };
}
