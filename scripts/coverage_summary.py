"""汇总 cobertura 覆盖率；策略核心（Xiansi.Guard.Policy.*）要求 100% 分支覆盖。
用法：python -I scripts/coverage_summary.py <cobertura.xml> [--out <summary.md>]
退出码：策略核心未达 100% 分支覆盖时为 1。"""
import sys, re, xml.etree.ElementTree as ET
from collections import defaultdict

path = sys.argv[1]
out = sys.argv[sys.argv.index('--out') + 1] if '--out' in sys.argv else None
root = ET.parse(path).getroot()
rows = defaultdict(lambda: [0, 0, 0, 0, []])  # lines_cov, lines_total, br_cov, br_total, misses
for cls in root.iter('class'):
    name = cls.get('name').split('/')[0].split('<')[0]
    fn = cls.get('filename')
    r = rows[name]
    for line in cls.iter('line'):
        r[1] += 1
        if int(line.get('hits')) > 0:
            r[0] += 1
        if line.get('branch') == 'True':
            m = re.search(r'\((\d+)/(\d+)\)', line.get('condition-coverage', ''))
            if m:
                c, t = int(m.group(1)), int(m.group(2))
                r[2] += c
                r[3] += t
                if c < t:
                    r[4].append(f"{fn}:{line.get('number')} ({c}/{t})")

def pct(a, b):
    return 100.0 if b == 0 else 100.0 * a / b

def agg(pred):
    s = [0, 0, 0, 0]
    for n, r in rows.items():
        if pred(n):
            for i in range(4):
                s[i] += r[i]
    return s

lines = ["# 覆盖率汇总（coverlet，Xiansi.Guard）", "",
         "| 范围 | 行覆盖 | 分支覆盖 |", "|---|---|---|"]
groups = [("策略核心 Xiansi.Guard.Policy", lambda n: n.startswith('Xiansi.Guard.Policy')),
          ("引擎 Xiansi.Guard.Engine", lambda n: n.startswith('Xiansi.Guard.Engine')),
          ("通道 Xiansi.Guard.Channels", lambda n: n.startswith('Xiansi.Guard.Channels')),
          ("存储 Xiansi.Guard.Storage", lambda n: n.startswith('Xiansi.Guard.Storage')),
          ("Win32 / IO 适配层 Xiansi.Guard.Platform", lambda n: n.startswith('Xiansi.Guard.Platform')),
          ("全部（不含 CsWin32 生成代码）", lambda n: not n.startswith('Windows.Win32'))]
for title, pred in groups:
    s = agg(pred)
    lines.append(f"| {title} | {pct(s[0], s[1]):.1f}% ({s[0]}/{s[1]}) | {pct(s[2], s[3]):.1f}% ({s[2]}/{s[3]}) |")
lines += ["", "## 策略核心逐类", "", "| 类 | 行 | 分支 |", "|---|---|---|"]
misses = []
for n in sorted(rows):
    if n.startswith('Xiansi.Guard.Policy'):
        r = rows[n]
        lines.append(f"| {n} | {pct(r[0], r[1]):.1f}% | {pct(r[2], r[3]):.1f}% ({r[2]}/{r[3]}) |")
        misses += r[4]
policy = agg(lambda n: n.startswith('Xiansi.Guard.Policy'))
ok = policy[2] == policy[3] and policy[0] == policy[1]
lines += ["", "策略核心 100% 分支覆盖：" + ("**达到**" if ok else "**未达到**")]
if misses:
    lines += ["", "未覆盖的分支："] + [f"- {m}" for m in misses]
text = "\n".join(lines) + "\n"
print(text)
if out:
    open(out, 'w', encoding='utf-8').write(text)
sys.exit(0 if ok else 1)
