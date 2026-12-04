import {
  Badge,
  Button,
  Card,
  makeStyles,
  MessageBar,
  MessageBarBody,
  MessageBarTitle,
  Spinner,
  Tab,
  TabList,
  Text,
  tokens,
} from '@fluentui/react-components';
import { useCallback, useEffect, useState } from 'react';
import type { SkillDetail, SkillIndexItem, SkillLedgerEntry, SkillStatus } from '../bridge/contract';
import { useBridge } from '../bridge/react';
import { Section } from '../components/Section';
import { formatTime } from '../format';
import { UntrustedText } from '../text/UntrustedText';

const useStyles = makeStyles({
  col: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalM },
  row: { display: 'flex', gap: tokens.spacingHorizontalS, alignItems: 'center', flexWrap: 'wrap' },
  card: { padding: tokens.spacingHorizontalM, display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalS },
  contentBox: {
    padding: tokens.spacingHorizontalS,
    borderRadius: tokens.borderRadiusMedium,
    backgroundColor: tokens.colorNeutralBackground3,
    whiteSpace: 'pre-wrap',
    wordBreak: 'break-word',
    fontFamily: tokens.fontFamilyMonospace,
    fontSize: tokens.fontSizeBase200,
  },
  ledgerList: {
    margin: 0,
    paddingLeft: '18px',
    display: 'flex',
    flexDirection: 'column',
    gap: tokens.spacingVerticalXS,
  },
  hint: { color: tokens.colorNeutralForeground3 },
});

const SKILL_STATUS_LABELS: Record<SkillStatus, string> = {
  active: '已生效',
  pending_approval: '待审批（暂存）',
  archived: '已归档',
};

const SKILL_STATUS_COLORS: Record<SkillStatus, 'success' | 'danger' | 'subtle'> = {
  active: 'success',
  pending_approval: 'danger',
  archived: 'subtle',
};

type SkillFilter = 'all' | SkillStatus;

export function SkillsPanel() {
  const s = useStyles();
  const bridge = useBridge();
  const [filter, setFilter] = useState<SkillFilter>('all');
  const [skills, setSkills] = useState<SkillIndexItem[]>([]);
  const [details, setDetails] = useState<Record<string, SkillDetail>>({});
  const [ledgers, setLedgers] = useState<Record<string, SkillLedgerEntry[]>>({});
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    setErr(null);
    try {
      const res = await bridge.call('skills.list', filter === 'all' ? { limit: 100 } : { status: filter, limit: 100 });
      setSkills(res.skills);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, [bridge, filter]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const toggleDetail = async (skillId: string) => {
    if (details[skillId]) {
      setDetails((prev) => {
        const next = { ...prev };
        delete next[skillId];
        return next;
      });
      return;
    }
    setBusyId(skillId);
    try {
      const res = await bridge.call('skills.get', { skill_id: skillId });
      setDetails((prev) => ({ ...prev, [skillId]: res.skill }));
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyId(null);
    }
  };

  const toggleLedger = async (skillId: string) => {
    if (ledgers[skillId]) {
      setLedgers((prev) => {
        const next = { ...prev };
        delete next[skillId];
        return next;
      });
      return;
    }
    setBusyId(skillId);
    try {
      const res = await bridge.call('skills.ledger', { skill_id: skillId, limit: 50 });
      setLedgers((prev) => ({ ...prev, [skillId]: res.entries }));
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyId(null);
    }
  };

  const runAction = async (skillId: string, action: 'skills.approve' | 'skills.reject' | 'skills.archive', reason: string) => {
    setBusyId(skillId);
    setErr(null);
    try {
      await bridge.call(action, { skill_id: skillId, reason });
      await refresh();
      if (ledgers[skillId]) {
        const l = await bridge.call('skills.ledger', { skill_id: skillId, limit: 50 });
        setLedgers((prev) => ({ ...prev, [skillId]: l.entries }));
      }
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <Section title="技能管理与污染待审" testId="skills-panel">
      <div className={s.row}>
        <TabList selectedValue={filter} onTabSelect={(_, d) => setFilter(d.value as SkillFilter)} aria-label="技能状态筛选">
          <Tab value="all">全部</Tab>
          <Tab value="pending_approval">待审批</Tab>
          <Tab value="active">已生效</Tab>
          <Tab value="archived">已归档</Tab>
        </TabList>
        <Button size="small" onClick={() => void refresh()} disabled={loading}>
          刷新
        </Button>
      </div>

      {err && (
        <MessageBar intent="error">
          <MessageBarBody>{err}</MessageBarBody>
        </MessageBar>
      )}
      {loading && <Spinner size="small" label="正在读取技能列表…" />}
      {!loading && skills.length === 0 && (
        <Text size={200} className={s.hint}>
          当前没有符合条件的技能。
        </Text>
      )}

      <div className={s.col}>
        {skills.map((sk) => {
          const isBusy = busyId === sk.skill_id;
          const detail = details[sk.skill_id];
          const ledger = ledgers[sk.skill_id];
          return (
            <Card key={sk.skill_id} className={s.card} data-testid={`skill-${sk.skill_id}`}>
              <div className={s.row}>
                <Badge appearance="tint" color={SKILL_STATUS_COLORS[sk.status]} data-testid="skill-status">
                  {SKILL_STATUS_LABELS[sk.status]}
                </Badge>
                {sk.tainted && (
                  <Badge appearance="filled" color="danger">
                    受污染周期产出
                  </Badge>
                )}
                <Text weight="semibold" size={400}>
                  <UntrustedText text={sk.name} /> (v{sk.version})
                </Text>
                <Text size={200} className={s.hint}>
                  {formatTime(sk.updated_at)}
                </Text>
              </div>

              <Text>
                <UntrustedText text={sk.summary} />
              </Text>

              {sk.status === 'pending_approval' && (
                <MessageBar intent="warning" layout="multiline" data-testid="skill-pending-warning">
                  <MessageBarBody>
                    <MessageBarTitle>来自受污染周期，批准前不会生效</MessageBarTitle>
                    该技能处于暂存状态，绝不会进入大脑索引或被自动加载。请先展开核查完整正文，再决定批准转正或拒绝归档。
                  </MessageBarBody>
                </MessageBar>
              )}

              <div className={s.row}>
                <Button size="small" disabled={isBusy} onClick={() => void toggleDetail(sk.skill_id)}>
                  {detail ? '收起正文' : '查看正文'}
                </Button>
                <Button size="small" disabled={isBusy} onClick={() => void toggleLedger(sk.skill_id)}>
                  {ledger ? '收起账本' : '查看账本'}
                </Button>
                {sk.status === 'pending_approval' && (
                  <>
                    <Button
                      size="small"
                      appearance="primary"
                      disabled={isBusy}
                      onClick={() => void runAction(sk.skill_id, 'skills.approve', '用户在控制台人工核查批准')}
                    >
                      批准转正
                    </Button>
                    <Button
                      size="small"
                      disabled={isBusy}
                      onClick={() => void runAction(sk.skill_id, 'skills.reject', '用户在控制台拒绝并归档')}
                    >
                      拒绝归档
                    </Button>
                  </>
                )}
                {sk.status === 'active' && (
                  <Button
                    size="small"
                    disabled={isBusy}
                    onClick={() => void runAction(sk.skill_id, 'skills.archive', '用户在控制台手动归档')}
                  >
                    归档
                  </Button>
                )}
              </div>

              {detail && (
                <div className={s.contentBox} data-testid={`skill-content-${sk.skill_id}`}>
                  <UntrustedText text={detail.content} />
                </div>
              )}

              {ledger && (
                <div data-testid={`skill-ledger-${sk.skill_id}`}>
                  <Text weight="semibold" size={200}>
                    只追加审计账本（共 {ledger.length} 条）
                  </Text>
                  <ul className={s.ledgerList}>
                    {ledger.map((e) => (
                      <li key={e.seq}>
                        #{e.seq} [{e.action}] {e.from_status ?? '—'} → {e.to_status}（操作者：{e.actor}，{formatTime(e.at)}）
                        {e.reason && (
                          <>
                            {' · '}
                            <UntrustedText text={e.reason} />
                          </>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </Card>
          );
        })}
      </div>
    </Section>
  );
}
