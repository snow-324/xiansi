import {
  Badge,
  Button,
  Field,
  Input,
  makeStyles,
  Spinner,
  Text,
  tokens,
} from '@fluentui/react-components';
import { useCallback, useEffect, useState } from 'react';
import type { GamesListResult } from '../bridge/contract';
import { describeError } from '../bridge/client';
import { useAction, useBridge } from '../bridge/react';
import { KeyValues, Section } from '../components/Section';
import { formatTime } from '../format';
import { UntrustedText } from '../text/UntrustedText';

const useStyles = makeStyles({
  col: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalS },
  row: { display: 'flex', gap: tokens.spacingHorizontalS, alignItems: 'center', flexWrap: 'wrap' },
  chip: {
    display: 'inline-flex',
    alignItems: 'center',
    gap: tokens.spacingHorizontalXS,
    padding: `2px ${tokens.spacingHorizontalS}`,
    borderRadius: tokens.borderRadiusMedium,
    backgroundColor: tokens.colorNeutralBackground3,
  },
  mono: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200 },
  hint: { color: tokens.colorNeutralForeground3 },
  err: { color: tokens.colorPaletteRedForeground1 },
  ok: { color: tokens.colorPaletteGreenForeground1 },
});

const FORBIDDEN_SYSTEM_PROCESSES = new Set([
  'explorer.exe',
  'svchost.exe',
  'csrss.exe',
  'lsass.exe',
  'wininit.exe',
  'winlogon.exe',
  'services.exe',
  'smss.exe',
  'dwm.exe',
  'ntoskrnl.exe',
  'taskmgr.exe',
  'cmd.exe',
  'powershell.exe',
  'pwsh.exe',
  'conhost.exe',
  'rundll32.exe',
  'regedit.exe',
  'msiexec.exe',
  'spoolsv.exe',
  'searchhost.exe',
  'shellexperiencehost.exe',
  'startmenuexperiencehost.exe',
  'sihost.exe',
  'ctfmon.exe',
  'dllhost.exe',
  'taskhostw.exe',
  'audiodg.exe',
  'fontdrvhost.exe',
  'wmiprvse.exe',
  'trustedinstaller.exe',
  'tiworker.exe',
  'msmpeng.exe',
  'securityhealthservice.exe',
  'xiansi.guard.exe',
  'xiansi.core.exe',
  'xiansi.supervisor.exe',
  'xiansi.shell.exe',
  'xiansi.confirm.exe',
]);

export function validateGameProcessName(raw: string): string | null {
  const s = raw.trim();
  if (s.length < 5 || s.length > 64) {
    return '进程名需为 5–64 字符的 .exe 文件名';
  }
  if (s.includes('..') || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,59}\.exe$/i.test(s)) {
    return '只允许纯 .exe 进程名，禁止路径、通配符或空白字符';
  }
  if (FORBIDDEN_SYSTEM_PROCESSES.has(s.toLowerCase())) {
    return '禁止将 Windows 系统进程或闲思核心进程加入游戏让路清单';
  }
  return null;
}

/** M8-3 设置页子面板：游戏让路清单管理。 */
export function GamesSettings() {
  const s = useStyles();
  const bridge = useBridge();
  const act = useAction();

  const [data, setData] = useState<GamesListResult | null>(null);
  const [draft, setDraft] = useState<string[]>([]);
  const [input, setInput] = useState('');
  const [inputErr, setInputErr] = useState<string | null>(null);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await bridge.call('games.list', {});
      setData(res);
      setDraft(res.custom_processes);
      setLoadErr(null);
    } catch (e) {
      setLoadErr(describeError(e));
    }
  }, [bridge]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleAdd = () => {
    const trimmed = input.trim();
    const err = validateGameProcessName(trimmed);
    if (err) {
      setInputErr(err);
      return;
    }
    if (draft.some((x) => x.toLowerCase() === trimmed.toLowerCase())) {
      setInputErr('该进程已在自定义清单中');
      return;
    }
    if (draft.length >= 100) {
      setInputErr('自定义游戏清单最多 100 项');
      return;
    }
    setDraft((prev) => [...prev, trimmed]);
    setInput('');
    setInputErr(null);
    setSavedMsg(null);
  };

  const handleRemove = (proc: string) => {
    setDraft((prev) => prev.filter((x) => x !== proc));
    setSavedMsg(null);
  };

  const handleSave = async () => {
    setSavedMsg(null);
    const res = await act.run(() => bridge.call('games.set', { custom_processes: draft }));
    if (res) {
      setData((prev) => (prev ? { ...prev, custom_processes: res.custom_processes, updated_at: res.updated_at } : prev));
      setDraft(res.custom_processes);
      setSavedMsg(`已保存 ${res.custom_processes.length} 个自定义游戏进程`);
    }
  };

  const dirty =
    data !== null &&
    (draft.length !== data.custom_processes.length || draft.some((v, i) => v !== data.custom_processes[i]));

  return (
    <Section title="游戏让路清单" testId="games-settings">
      <Text size={200} className={s.hint}>
        检测到内置或自定义游戏进程运行时，闲思会自动让路并暂停自主唤醒。只接受合法 `.exe` 进程名，禁止路径、通配符与系统关键进程。
      </Text>
      {loadErr && (
        <Text className={s.err} role="alert">
          读取游戏清单失败：{loadErr}
        </Text>
      )}
      {!data && !loadErr && <Spinner size="tiny" label="正在读取游戏清单…" />}
      {data && (
        <div className={s.col}>
          <KeyValues
            items={[
              ['内置游戏库', `${data.builtin_count} 个内置进程`],
              [
                '当前检测状态',
                data.active_game ? (
                  <Badge appearance="filled" color="warning" data-testid="games-active-badge">
                    正在让路：<UntrustedText text={data.active_game} showWarnings={false} />
                  </Badge>
                ) : (
                  <Badge appearance="tint" color="informative" data-testid="games-active-badge">
                    未检测到游戏运行
                  </Badge>
                ),
              ],
              ['最近更新', formatTime(data.updated_at)],
            ]}
          />

          <div className={s.row}>
            <Field
              label="新增自定义进程（.exe）"
              validationState={inputErr ? 'error' : 'none'}
              validationMessage={inputErr ?? undefined}
            >
              <Input
                value={input}
                onChange={(_, d) => {
                  setInput(d.value);
                  setInputErr(null);
                }}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') handleAdd();
                }}
                placeholder="例如：BlackMythWukong.exe"
                aria-label="自定义游戏进程名"
              />
            </Field>
            <Button onClick={handleAdd} disabled={act.busy}>
              添加进程
            </Button>
          </div>

          <div className={s.row} data-testid="games-custom-list">
            {draft.length === 0 ? (
              <Text size={200} className={s.hint}>
                尚未添加自定义游戏进程。
              </Text>
            ) : (
              draft.map((proc) => (
                <span key={proc} className={s.chip}>
                  <span className={s.mono}>
                    <UntrustedText text={proc} showWarnings={false} />
                  </span>
                  <Button
                    size="small"
                    appearance="subtle"
                    aria-label={`移除 ${proc}`}
                    onClick={() => handleRemove(proc)}
                    disabled={act.busy}
                  >
                    移除
                  </Button>
                </span>
              ))
            )}
          </div>

          <div className={s.row}>
            <Button appearance="primary" disabled={!dirty || act.busy} onClick={() => void handleSave()}>
              保存游戏清单
            </Button>
          </div>
          {act.error && (
            <Text className={s.err} role="alert">
              保存失败：{act.error}
            </Text>
          )}
          {savedMsg && !act.error && (
            <Text className={s.ok} role="status" data-testid="games-saved-status">
              {savedMsg}
            </Text>
          )}
        </div>
      )}
    </Section>
  );
}
