import { makeStyles, mergeClasses } from '@fluentui/react-components';
import type { LifeState } from '../bridge/contract';

const useStyles = makeStyles({
  wrap: {
    position: 'relative',
    display: 'inline-flex',
    alignItems: 'center',
    justifyContent: 'center',
    flexShrink: 0,
  },
  ringOuter: {
    transformOrigin: '50% 50%',
    animationName: {
      '0%': { transform: 'rotate(0deg)' },
      '100%': { transform: 'rotate(360deg)' },
    },
    animationDuration: '34s',
    animationTimingFunction: 'linear',
    animationIterationCount: 'infinite',
    '@media (prefers-reduced-motion: reduce)': {
      animationName: 'none',
    },
  },
  ringOuterFast: {
    animationDuration: '14s',
  },
  ringInner: {
    transformOrigin: '50% 50%',
    animationName: {
      '0%': { transform: 'rotate(360deg)' },
      '100%': { transform: 'rotate(0deg)' },
    },
    animationDuration: '22s',
    animationTimingFunction: 'linear',
    animationIterationCount: 'infinite',
    '@media (prefers-reduced-motion: reduce)': {
      animationName: 'none',
    },
  },
  corePulse: {
    transformOrigin: '50% 50%',
    animationName: {
      '0%': { transform: 'scale(0.94)', opacity: 0.86 },
      '50%': { transform: 'scale(1.04)', opacity: 1 },
      '100%': { transform: 'scale(0.94)', opacity: 0.86 },
    },
    animationDuration: '5.2s',
    animationTimingFunction: 'ease-in-out',
    animationIterationCount: 'infinite',
    '@media (prefers-reduced-motion: reduce)': {
      animationName: 'none',
    },
  },
  coreFast: {
    animationDuration: '2.4s',
  },
  pausedAnim: {
    animationPlayState: 'paused',
  },
});

// 温润简报低饱和色系：青松黛绿 / 暖琥珀 / 石灰 / 朱砂印章
const STATE_PALETTE: Record<LifeState, { primary: string; secondary: string; glow: string }> = {
  starting: { primary: '#2F7D6C', secondary: '#77B8A7', glow: 'rgba(47, 125, 108, 0.16)' },
  awake: { primary: '#1F5C4E', secondary: '#5FA896', glow: 'rgba(31, 92, 78, 0.20)' },
  sleeping: { primary: '#3A6F63', secondary: '#89B7AC', glow: 'rgba(58, 111, 99, 0.14)' },
  yielding: { primary: '#9A5B13', secondary: '#D49A4C', glow: 'rgba(154, 91, 19, 0.16)' },
  paused: { primary: '#787167', secondary: '#ABA397', glow: 'rgba(120, 113, 103, 0.14)' },
  safe_mode: { primary: '#B83227', secondary: '#DF6E62', glow: 'rgba(184, 50, 39, 0.20)' },
};

/**
 * 闲思数字生命的纯离线矢量生命节律标（SVG）。
 * 以安静精密的刻度环与柔和呼吸表达实时生命态，遵守 prefers-reduced-motion。
 */
export function LifeOrb({
  state,
  size = 48,
  thinking = false,
}: {
  state: LifeState;
  size?: number;
  thinking?: boolean;
}) {
  const s = useStyles();
  const palette = STATE_PALETTE[state];
  const isStill = state === 'paused' || state === 'yielding';
  const isActive = state === 'awake' || thinking;
  const gradId = `xiansi-orb-${state}-${size}`;

  return (
    <span className={s.wrap} style={{ width: size, height: size }} aria-hidden="true">
      <svg width={size} height={size} viewBox="0 0 64 64" fill="none">
        <defs>
          <radialGradient id={gradId} cx="38%" cy="34%" r="68%">
            <stop offset="0%" stopColor={palette.secondary} stopOpacity="0.92" />
            <stop offset="68%" stopColor={palette.primary} stopOpacity="0.88" />
            <stop offset="100%" stopColor={palette.primary} stopOpacity="0.22" />
          </radialGradient>
        </defs>
        <circle cx="32" cy="32" r="28" fill={palette.glow} />
        <circle
          cx="32"
          cy="32"
          r="26"
          stroke={palette.primary}
          strokeOpacity="0.32"
          strokeWidth="1"
          strokeDasharray="2 5"
          className={mergeClasses(s.ringOuter, isActive && s.ringOuterFast, isStill && s.pausedAnim)}
        />
        <path
          d="M 32 11 A 21 21 0 0 1 52.5 28 M 32 53 A 21 21 0 0 1 11.5 36"
          stroke={palette.secondary}
          strokeOpacity="0.68"
          strokeWidth="1.25"
          strokeLinecap="round"
          className={mergeClasses(s.ringInner, isStill && s.pausedAnim)}
        />
        <circle
          cx="32"
          cy="32"
          r="12.5"
          fill={`url(#${gradId})`}
          className={mergeClasses(s.corePulse, isActive && s.coreFast, isStill && s.pausedAnim)}
        />
        <circle cx="28.5" cy="28.5" r="2.6" fill="#FBF9F5" fillOpacity="0.52" />
      </svg>
    </span>
  );
}
