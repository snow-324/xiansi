import { describe, expect, it } from 'vitest';
import { checkBaseUrl } from './baseUrl';

describe('模型接口地址规则（第 3 条）', () => {
  it.each([
    'https://api.example.com/v1',
    'HTTPS://API.EXAMPLE.COM/v1',
    'https://api.example.com:8443/v1?x=1',
    'https://[2001:db8::1]/v1',
    'http://127.0.0.1:8080/v1',
    'http://localhost:11434/v1',
    'HTTP://LOCALHOST/v1',
    'http://[::1]:8000/v1',
    'http://127.0.0.1',
    '  https://api.example.com/v1  ',
  ])('接受 %s', (u) => {
    expect(checkBaseUrl(u)).toMatchObject({ ok: true, value: u.trim() });
  });

  it.each([
    ['http://api.example.com/v1', 'http_not_loopback'],
    ['http://192.168.1.10:8080/v1', 'http_not_loopback'],
    ['http://10.0.0.1/v1', 'http_not_loopback'],
    ['http://127.0.0.2/v1', 'http_not_loopback'],
    ['http://127.1/v1', 'http_not_loopback'], // 浏览器会规范化成 127.0.0.1，这里按原文拒绝
    ['http://0x7f000001/v1', 'http_not_loopback'],
    ['http://2130706433/v1', 'http_not_loopback'],
    ['http://[::ffff:127.0.0.1]/v1', 'http_not_loopback'],
    ['http://localhost.evil.example/v1', 'http_not_loopback'],
    ['http://localhost./v1', 'http_not_loopback'],
    ['http://0.0.0.0/v1', 'http_not_loopback'],
    ['http://localhost@evil.example/v1', 'userinfo'],
    ['https://user:pass@api.example.com/v1', 'userinfo'],
    ['http://evil.example\\@localhost/v1', 'bad_chars'],
    ['https://api.example.com/v1#frag', 'fragment'],
    ['file:///C:/Windows/System32', 'scheme'],
    ['ftp://api.example.com/', 'scheme'],
    ['javascript:alert(1)', 'scheme'],
    ['ws://localhost:8080/', 'scheme'],
    ['https:api.example.com', 'scheme'],
    ['//api.example.com/v1', 'scheme'],
    ['api.example.com/v1', 'scheme'],
    ['https://', 'malformed'],
    ['https://api.example.com:99999/', 'malformed'],
    ['https://api.example.com/v 1', 'bad_chars'],
    ['https://api.example.com/\u202Ev1', 'bad_chars'],
    ['', 'empty'],
    ['   ', 'empty'],
    ['https://a.example/' + 'x'.repeat(2048), 'too_long'],
  ])('拒绝 %s（%s）', (u, problem) => {
    const r = checkBaseUrl(u);
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.problem).toBe(problem);
      expect(r.message.length).toBeGreaterThan(0);
    }
  });
});
