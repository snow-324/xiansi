import { Button, Checkbox, makeStyles, Text, Textarea, tokens } from '@fluentui/react-components';
import { Send20Regular } from '@fluentui/react-icons';
import { useState } from 'react';
import type { Overview } from '../bridge/contract';
import { useAction, useBridge } from '../bridge/react';
import { formatTime } from '../format';

const useStyles = makeStyles({
  row: { display: 'flex', gap: tokens.spacingHorizontalS, alignItems: 'flex-end' },
  input: { flexGrow: 1 },
  meta: { display: 'flex', gap: tokens.spacingHorizontalM, alignItems: 'center', flexWrap: 'wrap', marginTop: tokens.spacingVerticalXXS },
  hint: { color: tokens.colorNeutralForeground3 },
  err: { color: tokens.colorPaletteRedForeground1 },
  ok: { color: tokens.colorPaletteGreenForeground1 },
});

const MAX = 2000;

/**
 * 指令输入框：你给闲思发指令的入口。「暂停」时也能用（总方案 6.4：暂停只停自主唤醒，你的指令照常执行）。
 * 勾选「删除指令」时，先经 Guard 建一张 2 小时有效的指令票据（`tickets.create`，来源 console），再把票据号随指令一起发出。
 */
export function CommandBox({ overview }: { overview: Overview | null }) {
  const s = useStyles();
  const bridge = useBridge();
  const act = useAction();
  const [text, setText] = useState('');
  const [isDelete, setIsDelete] = useState(false);
  const [sent, setSent] = useState<string | null>(null);
  const coreDown = overview ? !overview.connections.core : false;
  const paused = overview?.activity_mode === 'paused';

  const send = async () => {
    const t = text.trim();
    if (!t) return;
    const r = await act.run(async () => {
      let ticket: string | undefined;
      let note = '';
      if (isDelete) {
        const tk = await bridge.call('tickets.create', { source: 'console', text: t });
        ticket = tk.ticket_id;
        note = `，删除授权票据 ${tk.ticket_id} 到 ${formatTime(tk.expires_at)} 有效`;
      }
      const res = await bridge.call('command.send', ticket ? { text: t, ticket_id: ticket } : { text: t });
      return { res, note };
    });
    if (r) {
      setSent(`已发送（${r.res.command_id}${r.note}）`);
      setText('');
      setIsDelete(false);
    }
  };

  return (
    <div>
      <div className={s.row}>
        <Textarea
          className={s.input}
          value={text}
          onChange={(_, d) => {
            setText(d.value.slice(0, MAX));
            setSent(null);
          }}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
              e.preventDefault();
              void send();
            }
          }}
          placeholder={coreDown ? '大脑没有运行（安全模式），暂时不能发指令' : '给闲思发指令，比如「把下载里三个月前的安装包整理一下」（Ctrl+Enter 发送）'}
          aria-label="指令"
          resize="vertical"
          rows={2}
          disabled={coreDown}
        />
        <Button appearance="primary" icon={<Send20Regular />} onClick={send} disabled={act.busy || coreDown || !text.trim()}>
          发送
        </Button>
      </div>
      <div className={s.meta}>
        <Checkbox
          checked={isDelete}
          onChange={(_, d) => setIsDelete(d.checked === true)}
          label="这是删除指令（同时建一张 2 小时有效的删除授权票据；永久删除仍要你逐张确认）"
          disabled={coreDown}
        />
        {paused && <Text size={200} className={s.hint}>暂停中：你的指令照常执行，执行完回到暂停。</Text>}
        {act.error && (
          <Text size={200} className={s.err} role="alert">
            发送失败：{act.error}
          </Text>
        )}
        {sent && (
          <Text size={200} className={s.ok} role="status">
            {sent}
          </Text>
        )}
      </div>
    </div>
  );
}
