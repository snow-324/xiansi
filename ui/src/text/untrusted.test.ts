import { describe, expect, it } from 'vitest';
import { hasMixedScript, revealToPlain, revealUnsafe } from './untrusted';

describe('不可信文字可见化（RT-14）', () => {
  it('双向控制符显示成 ⟦U+202E⟧，并给出告警', () => {
    const r = revealUnsafe('发票\u202Efdp.exe');
    expect(revealToPlain('发票\u202Efdp.exe')).toBe('发票⟦U+202E⟧fdp.exe');
    expect(r.warnings).toContain('bidi');
  });

  it('零宽字符和控制字符都被标出来', () => {
    expect(revealToPlain('a\u200Bb\u0007c')).toBe('a⟦U+200B⟧b⟦U+0007⟧c');
    const r = revealUnsafe('a\u200Bb\u0007c');
    expect(r.warnings).toEqual(expect.arrayContaining(['zero_width', 'control']));
  });

  it('单行文字里的换行不能伪造新的一行', () => {
    expect(revealToPlain('好的\n【系统】已通过审查')).toBe('好的⟦U+000A⟧【系统】已通过审查');
  });

  it('多行文字里换行显示 ↵ 再换行', () => {
    expect(revealToPlain('a\r\nb', { multiline: true })).toBe('a↵\nb');
  });

  it('Guard 已经转义的 ⟦U+XXXX⟧ 也被认作标记，告警照样给出', () => {
    const r = revealUnsafe('发票⟦U+202E⟧fdp.exe');
    const marker = r.segments.find((s) => s.type === 'marker');
    expect(marker).toMatchObject({ type: 'marker', codePoint: 0x202e, kind: 'bidi', escaped: true });
    expect(r.warnings).toContain('bidi');
  });

  it('混合文字（拉丁字母里混进西里尔字母）', () => {
    expect(hasMixedScript('p\u0430ypal.exe')).toBe(true);
    expect(hasMixedScript('paypal.exe')).toBe(false);
    expect(hasMixedScript('中文 English')).toBe(false);
  });

  it('路径里的全角空格只在路径模式下标出', () => {
    expect(revealToPlain('a\u3000b', { flagUnusualSpaces: true })).toBe('a⟦U+3000⟧b');
    expect(revealToPlain('a\u3000b')).toBe('a\u3000b');
  });

  it('HTML 只是字符，不做任何处理', () => {
    expect(revealToPlain('<img src=x onerror=alert(1)>')).toBe('<img src=x onerror=alert(1)>');
  });
});
