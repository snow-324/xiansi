import { FluentProvider, webLightTheme } from '@fluentui/react-components';
import { render } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { parseMarkdownBlocks, sanitizeSafeUrl } from './markdown';
import { SafeMarkdown } from './SafeMarkdown';

function renderMd(text: string) {
  return render(
    <FluentProvider theme={webLightTheme}>
      <SafeMarkdown text={text} data-testid="md-root" />
    </FluentProvider>,
  );
}

describe('sanitizeSafeUrl 安全 URL 校验', () => {
  it('允许规范 http/https URL，剥离尖括号与可选标题', () => {
    expect(sanitizeSafeUrl('https://example.com/docs?q=1#top')).toBe('https://example.com/docs?q=1#top');
    expect(sanitizeSafeUrl('  <http://example.com/path>  ')).toBe('http://example.com/path');
    expect(sanitizeSafeUrl('https://example.com/guide "使用指南"')).toBe('https://example.com/guide');
  });

  it('拒绝 javascript:/data:/vbscript:/file:/blob:、协议相对、混淆与凭据 URL', () => {
    const blocked = [
      '',
      '   ',
      'javascript:alert(1)',
      'JAVASCRIPT:alert(1)',
      'java\tscript:alert(1)',
      'java\nscript:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      'vbscript:msgbox(1)',
      'file:///C:/Windows/System32/cmd.exe',
      'blob:https://example.com/1234',
      '//evil.example.com/payload.js',
      'https:///missing-host',
      'https://user:pass@evil.example.com/',
      'https://user@evil.example.com/',
      'https://example.com/\u202Eexe',
      'https://example.com/\u200Bpath',
      'https://example.com/\u0007bell',
      'https://example.com/<tag>',
    ];
    for (const raw of blocked) {
      expect(sanitizeSafeUrl(raw)).toBeNull();
    }
  });
});

describe('SafeMarkdown 语法渲染', () => {
  it('支持 h1-h6 标题及标题内行内样式', () => {
    const md = [
      '# **一级标题**',
      '## 二级标题',
      '### 三级标题',
      '#### 四级标题',
      '##### 五级标题',
      '###### 六级标题',
    ].join('\n\n');
    const { container } = renderMd(md);

    const h1 = container.querySelector('h1');
    expect(h1?.querySelector('strong')).toHaveTextContent('一级标题');
    expect(container.querySelector('h2')).toHaveTextContent('二级标题');
    expect(container.querySelector('h3')).toHaveTextContent('三级标题');
    expect(container.querySelector('h4')).toHaveTextContent('四级标题');
    expect(container.querySelector('h5')).toHaveTextContent('五级标题');
    expect(container.querySelector('h6')).toHaveTextContent('六级标题');
  });

  it('支持粗体、斜体、粗斜体、删除线、行内代码与转义，且 snake_case 不误触发斜体', () => {
    const md =
      '**粗体** *斜体* _空格斜体_ ***粗斜体*** ~~删除~~ `inline_code` \\*非斜体\\* my_snake_case_identifier';
    const { container } = renderMd(md);

    const strongs = Array.from(container.querySelectorAll('strong'));
    expect(strongs.map((el) => el.textContent)).toContain('粗体');
    const nestedEm = strongs.find((el) => el.textContent === '粗斜体')?.querySelector('em');
    expect(nestedEm).toHaveTextContent('粗斜体');

    const ems = Array.from(container.querySelectorAll('em')).map((el) => el.textContent);
    expect(ems).toContain('斜体');
    expect(ems).toContain('空格斜体');
    expect(ems).not.toContain('snake');

    expect(container.querySelector('del')).toHaveTextContent('删除');
    expect(container.querySelector('code')).toHaveTextContent('inline_code');
    expect(container).toHaveTextContent('*非斜体*');
    expect(container).toHaveTextContent('my_snake_case_identifier');
  });

  it('支持无序列表、带起始编号的有序列表、嵌套列表与任务列表', () => {
    const md = [
      '- 第一项',
      '  1. 子有序甲',
      '  2. 子有序乙',
      '- 第二项',
      '',
      '3. 从三开始',
      '4. 第四步',
      '',
      '- [ ] 待办事项',
      '- [x] 已完成事项',
    ].join('\n');
    const { container } = renderMd(md);

    const topUls = container.querySelectorAll('[data-testid="md-root"] > ul');
    expect(topUls.length).toBe(2);

    const nestedOl = topUls[0]?.querySelector('ol');
    expect(nestedOl).not.toBeNull();
    expect(nestedOl?.querySelectorAll('li').length).toBe(2);

    const orderedList = container.querySelector('[data-testid="md-root"] > ol');
    expect(orderedList?.getAttribute('start')).toBe('3');
    expect(orderedList?.querySelectorAll('li').length).toBe(2);

    const taskUl = topUls[1]!;
    expect(taskUl).toHaveTextContent('[ ]');
    expect(taskUl).toHaveTextContent('[x]');
    expect(taskUl.querySelector('[aria-label="未完成"]')).not.toBeNull();
    expect(taskUl.querySelector('[aria-label="已完成"]')).not.toBeNull();
  });

  it('支持围栏代码块、保留缩进/制表符且不误报控制字符告警', () => {
    const md = [
      '```typescript',
      'function greet(name: string) {',
      '\treturn `<script>${name}</script>`;',
      '}',
      '```',
      '',
      '~~~bash',
      'echo "hello"',
    ].join('\n');
    const { container } = renderMd(md);

    expect(container).toHaveTextContent('typescript');
    expect(container).toHaveTextContent('bash');
    const pres = container.querySelectorAll('pre');
    expect(pres.length).toBe(2);
    expect(pres[0]?.textContent).toContain('    return `<script>${name}</script>`;');
    expect(pres[1]?.textContent).toContain('echo "hello"');
    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('[data-testid="text-warning"]')).toBeNull();
  });

  it('支持引用块与分割线', () => {
    const md = ['> 第一行引用', '> - 引用内列表', '', '---', '', '后续正文'].join('\n');
    const { container } = renderMd(md);

    const bq = container.querySelector('blockquote');
    expect(bq).not.toBeNull();
    expect(bq).toHaveTextContent('第一行引用');
    expect(bq?.querySelector('ul > li')).toHaveTextContent('引用内列表');
    expect(container.querySelector('hr')).not.toBeNull();
  });

  it('支持 GFM 表格与列对齐', () => {
    const md = [
      '| 名称 | 数量 | 占比 |',
      '| :--- | :---: | ---: |',
      '| 日志 | **12** | `40%` |',
      '| 缓存 | 3 | 10% |',
    ].join('\n');
    const { container } = renderMd(md);

    const ths = Array.from(container.querySelectorAll('th'));
    expect(ths.map((t) => t.textContent)).toEqual(['名称', '数量', '占比']);
    expect(ths[0]?.style.textAlign).toBe('left');
    expect(ths[1]?.style.textAlign).toBe('center');
    expect(ths[2]?.style.textAlign).toBe('right');

    const rows = container.querySelectorAll('tbody tr');
    expect(rows.length).toBe(2);
    expect(rows[0]?.querySelector('strong')).toHaveTextContent('12');
    expect(rows[0]?.querySelector('code')).toHaveTextContent('40%');
  });

  it('允许安全的 https 链接（含自动链接与裸 URL），并附加 target/rel 安全属性', () => {
    const md = '查看 [文档](https://example.com/guide) 、<https://example.com/auto> 与 https://example.com/bare。';
    const { container } = renderMd(md);

    const links = Array.from(container.querySelectorAll('a'));
    expect(links.length).toBe(3);
    for (const a of links) {
      expect(a.getAttribute('target')).toBe('_blank');
      expect(a.getAttribute('rel')).toBe('noopener noreferrer');
    }
    expect(links[0]?.getAttribute('href')).toBe('https://example.com/guide');
    expect(links[1]?.getAttribute('href')).toBe('https://example.com/auto');
    expect(links[2]?.getAttribute('href')).toBe('https://example.com/bare');
  });
});

describe('SafeMarkdown XSS 与内容注入对抗测试', () => {
  it('原始 HTML 标签全部保留为字面纯文本，绝不生成危险 DOM 元素', () => {
    const payload = [
      '<script>window.__xss=1</script>',
      '<img src=x onerror="window.__xss=2">',
      '<svg onload="window.__xss=3"><circle /></svg>',
      '<iframe src="https://evil.example"></iframe>',
      '<b>假粗体</b> <!-- html comment -->',
    ].join('\n\n');
    const { container } = renderMd(payload);

    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('img')).toBeNull();
    expect(container.querySelector('svg')).toBeNull();
    expect(container.querySelector('iframe')).toBeNull();
    expect(container.querySelector('b')).toBeNull();

    expect(container).toHaveTextContent('<script>window.__xss=1</script>');
    expect(container).toHaveTextContent('<img src=x onerror="window.__xss=2">');
    expect(container).toHaveTextContent('<svg onload="window.__xss=3"><circle /></svg>');
    expect(container).toHaveTextContent('<iframe src="https://evil.example"></iframe>');
    expect(container).toHaveTextContent('<b>假粗体</b> <!-- html comment -->');
  });

  it('拦截各类危险协议与伪造链接，绝不生成可点 <a>', () => {
    const md = [
      '[点我1](javascript:alert(1))',
      '[点我2](JAVASCRIPT:alert(1))',
      '[点我3](java\tscript:alert(1))',
      '[点我4](data:text/html,<script>alert(1)</script>)',
      '[点我5](vbscript:msgbox(1))',
      '[点我6](file:///C:/Windows/cmd.exe)',
      '[点我7](https://user:pass@evil.example/login)',
      '<javascript:alert(1)>',
    ].join(' ');
    const { container } = renderMd(md);

    expect(container.querySelectorAll('a').length).toBe(0);
    const blockedSpans = container.querySelectorAll('[data-blocked-link="true"]');
    expect(blockedSpans.length).toBe(7);
    expect(container).toHaveTextContent('已拦截不安全链接');
    expect(container).toHaveTextContent('<javascript:alert(1)>');
  });

  it('绝不自动加载外部图片或执行图片 URL，一律渲染文本占位', () => {
    const md = '外图 ![追踪像素](https://evil.invalid/track.png) 与脚本 ![坏图](javascript:alert(1))';
    const { container } = renderMd(md);

    expect(container.querySelector('img')).toBeNull();
    const placeholders = Array.from(container.querySelectorAll('[data-blocked-image="true"]'));
    expect(placeholders.length).toBe(2);
    expect(placeholders[0]).toHaveTextContent('[图片：追踪像素]');
    expect(placeholders[1]).toHaveTextContent('[已拦截图片：坏图]');
  });

  it('保留标题/粗体/链接/表格中的 BiDi、零宽与控制字符可见标记，并汇总风险告警', () => {
    const md = [
      '## 标题\u202E反转',
      '',
      '正文包含 **零宽\u200B字符**、响铃\u0007 与已转义标记⟦U+202E⟧。',
      '',
      '| 列名 | 链接 |',
      '| --- | --- |',
      '| `code\u200B` | [安全\u202E文字](https://example.com) |',
    ].join('\n');
    const { container } = renderMd(md);

    expect(container).toHaveTextContent('⟦U+202E⟧');
    expect(container).toHaveTextContent('⟦U+200B⟧');
    expect(container).toHaveTextContent('⟦U+0007⟧');
    expect(container.querySelector('[data-testid="text-warning"]')).not.toBeNull();
  });

  it('深度嵌套与未闭合标记在线性时间内安全退化，不栈溢出不卡死', () => {
    const pathological = `${'['.repeat(200)}标题${']'.repeat(200)} ${'*'.repeat(100)}unclosed _bad \`code`;
    const t0 = performance.now();
    const blocks = parseMarkdownBlocks(pathological);
    const { container } = renderMd(pathological);
    const elapsed = performance.now() - t0;

    expect(blocks.length).toBeGreaterThan(0);
    expect(container).toHaveTextContent('标题');
    expect(elapsed).toBeLessThan(1000);
  });
});
