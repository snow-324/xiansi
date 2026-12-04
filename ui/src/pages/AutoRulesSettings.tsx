import {
  Badge,
  Button,
  Card,
  makeStyles,
  MessageBar,
  MessageBarBody,
  MessageBarTitle,
  Spinner,
  Switch,
  Text,
  tokens,
} from '@fluentui/react-components';
import { useCallback, useEffect, useState } from 'react';
import type { AutoRuleItem } from '../bridge/contract';
import { describeError } from '../bridge/client';
import { useAction, useBridge } from '../bridge/react';
import { Section } from '../components/Section';
import { formatTime } from '../format';
import { UntrustedText } from '../text/UntrustedText';

const useStyles = makeStyles({
  col: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalS },
  row: { display: 'flex', gap: tokens.spacingHorizontalS, alignItems: 'center', flexWrap: 'wrap' },
  card: { padding: tokens.spacingHorizontalM, display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalXS },
  confirmBox: {
    padding: tokens.spacingHorizontalS,
    borderRadius: tokens.borderRadiusMedium,
    border: `1px solid ${tokens.colorPaletteRedBorder2}`,
    backgroundColor: tokens.colorPaletteRedBackground1,
    display: 'flex',
    flexDirection: 'column',
    gap: tokens.spacingVerticalXS,
  },
  mono: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200 },
  hint: { color: tokens.colorNeutralForeground3 },
  err: { color: tokens.colorPaletteRedForeground1 },
  ok: { color: tokens.colorPaletteGreenForeground1 },
});

/** M8-3 设置页子面板：自动放行规则管理（启用/停用与二次确认删除，明确提示需通过 UAC 提权确认）。 */
export function AutoRulesSettings() {
  const s = useStyles();
  const bridge = useBridge();
  const act = useAction();

  const [rules, setRules] = useState<AutoRuleItem[] | null>(null);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await bridge.call('rules.list', {});
      setRules(res.items);
      setLoadErr(null);
    } catch (e) {
      setLoadErr(describeError(e));
    }
  }, [bridge]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleToggle = async (rule: AutoRuleItem, enabled: boolean) => {
    setStatusMsg(null);
    const res = await act.run(() => bridge.call('rules.set_enabled', { rule_id: rule.rule_id, enabled }));
    if (res) {
      setRules((prev) => (prev ? prev.map((r) => (r.rule_id === rule.rule_id ? { ...r, enabled: res.enabled } : r)) : prev));
      setStatusMsg(`规则 ${rule.rule_id} 已${res.enabled ? '启用' : '停用'}`);
    }
  };

  const handleDelete = async (ruleId: string) => {
    setStatusMsg(null);
    const res = await act.run(() => bridge.call('rules.delete', { rule_id: ruleId }));
    if (res) {
      setRules((prev) => (prev ? prev.filter((r) => r.rule_id !== ruleId) : prev));
      setConfirmDeleteId(null);
      setStatusMsg(`规则 ${ruleId} 已永久删除`);
    }
  };

  return (
    <Section title="自动放行规则管理" testId="auto-rules-settings">
      <MessageBar intent="warning" data-testid="auto-rules-uac-notice">
        <MessageBarBody>
          <MessageBarTitle>安全配置提示</MessageBarTitle>
          启用、停用或删除自动放行规则涉及 Guard 安全配置，提交后需通过 Windows UAC 提权确认窗口核验后才会生效。
        </MessageBarBody>
      </MessageBar>
      {loadErr && (
        <Text className={s.err} role="alert">
          读取自动规则失败：{loadErr}
        </Text>
      )}
      {act.error && (
        <Text className={s.err} role="alert">
          操作失败：{act.error}
        </Text>
      )}
      {statusMsg && !act.error && (
        <Text className={s.ok} role="status" data-testid="auto-rules-status">
          {statusMsg}
        </Text>
      )}
      {!rules && !loadErr && <Spinner size="tiny" label="正在读取自动放行规则…" />}
      {rules && rules.length === 0 && <Text className={s.hint}>当前没有任何自动放行规则。</Text>}
      {rules && rules.length > 0 && (
        <div className={s.col}>
          {rules.map((r) => (
            <Card key={r.rule_id} className={s.card} data-testid={`auto-rule-${r.rule_id}`}>
              <div className={s.row}>
                <Text weight="semibold">
                  <UntrustedText text={r.name} />
                </Text>
                <Badge appearance="tint" color={r.enabled ? 'success' : 'subtle'}>
                  {r.enabled ? '已启用' : '已停用'}
                </Badge>
                <Text size={200} className={s.mono}>
                  {r.rule_id}
                </Text>
              </div>
              <Text size={200}>
                工具：<UntrustedText text={r.tool} showWarnings={false} /> · 范围：<UntrustedText text={r.scope} />
              </Text>
              <Text size={200} className={s.hint}>
                命中次数：{r.hit_count} 次 · 最近命中：{r.last_hit_at ? formatTime(r.last_hit_at) : '从未命中'} · 创建于{' '}
                {formatTime(r.created_at)}
              </Text>
              <div className={s.row}>
                <Switch
                  checked={r.enabled}
                  disabled={act.busy}
                  label={r.enabled ? '启用中' : '已停用'}
                  aria-label={`切换规则 ${r.rule_id} 启用状态`}
                  onChange={(_, d) => void handleToggle(r, d.checked)}
                />
                <Button
                  size="small"
                  disabled={act.busy}
                  onClick={() => setConfirmDeleteId(r.rule_id)}
                >
                  删除规则
                </Button>
              </div>
              {confirmDeleteId === r.rule_id && (
                <div className={s.confirmBox} data-testid={`auto-rule-delete-confirm-${r.rule_id}`}>
                  <Text size={200}>
                    确认永久删除规则 <span className={s.mono}>{r.rule_id}</span>？该操作涉及安全配置，将触发 UAC 提权确认且不可撤销。
                  </Text>
                  <div className={s.row}>
                    <Button size="small" appearance="primary" disabled={act.busy} onClick={() => void handleDelete(r.rule_id)}>
                      确认删除
                    </Button>
                    <Button size="small" disabled={act.busy} onClick={() => setConfirmDeleteId(null)}>
                      取消
                    </Button>
                  </div>
                </div>
              )}
            </Card>
          ))}
        </div>
      )}
    </Section>
  );
}
