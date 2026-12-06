#!/usr/bin/env node
/**
 * 闲思（Xiansi）B 站持久化平台浏览器执行器（零外部 npm 依赖，基于本机 Edge/Chrome + CDP）。
 *
 * 安全护栏（ADR-047 / M9）：
 * 1. 严禁触碰用户真实浏览器配置目录（Chrome / Edge / Firefox / Brave User Data）；
 * 2. 严守 *.bilibili.com 域名白名单（仅测试模式 allow_loopback_for_test 允许回环 http）；
 * 3. 绝不传 --no-sandbox，零模拟键鼠/SetForegroundWindow/全局钩子，零公网 TCP 监听（仅 127.0.0.1 随机端口）；
 * 4. 遇 -352 / -412 / HTTP 412 / 极验滑块验证码立刻返回风控状态触发熔断，绝不自动过验证码；
 * 5. 上传草稿强制勾选「人工智能合成技术」声明、做 DOM 强断言并留存 PNG 截图证据。
 */

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const ALLOWED_NAV_HOSTS = new Set([
  'bilibili.com',
  'www.bilibili.com',
  'member.bilibili.com',
  't.bilibili.com',
  'space.bilibili.com',
  'passport.bilibili.com',
]);

function isLoopbackHost(host) {
  const h = (host || '').toLowerCase();
  return h === '127.0.0.1' || h === 'localhost' || h === '[::1]' || h === '::1';
}

function isAllowedTargetUrl(rawUrl, allowLoopback) {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return { allowed: false, code: 'empty_url', reason: 'target_url is empty' };
  }
  let u;
  try {
    u = new URL(rawUrl.trim());
  } catch {
    return { allowed: false, code: 'invalid_url', reason: 'invalid target_url' };
  }
  if (u.username || u.password) {
    return { allowed: false, code: 'url_userinfo_forbidden', reason: 'userinfo in URL is forbidden' };
  }
  const host = u.hostname.toLowerCase();
  if (u.protocol === 'http:') {
    if (allowLoopback && isLoopbackHost(host)) {
      return { allowed: true, code: 'allowed_test_loopback', url: u.href, host };
    }
    return { allowed: false, code: 'scheme_not_allowed:http', reason: 'http is only allowed for loopback tests' };
  }
  if (u.protocol !== 'https:') {
    return { allowed: false, code: `scheme_not_allowed:${u.protocol.replace(':', '')}`, reason: 'unsupported scheme' };
  }
  if (!ALLOWED_NAV_HOSTS.has(host)) {
    return { allowed: false, code: 'bili_host_not_allowed', reason: `host ${host} is not in Bilibili whitelist` };
  }
  return { allowed: true, code: 'allowed', url: u.href, host };
}

function isAllowedDocumentUrl(rawUrl, allowLoopback) {
  if (!rawUrl || rawUrl === 'about:blank' || rawUrl.startsWith('data:') || rawUrl.startsWith('blob:')) {
    return true;
  }
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    return false;
  }
  if (u.username || u.password) return false;
  const host = u.hostname.toLowerCase();
  if (u.protocol === 'http:') {
    return Boolean(allowLoopback && isLoopbackHost(host));
  }
  if (u.protocol !== 'https:') return false;
  return host === 'bilibili.com' || host.endsWith('.bilibili.com');
}

export function isRealBrowserProfileDir(profileDir) {
  if (!profileDir || typeof profileDir !== 'string') return true;
  const resolved = path.resolve(profileDir).replace(/\//g, '\\').toLowerCase();
  const forbiddenSegments = [
    '\\google\\chrome\\user data',
    '\\microsoft\\edge\\user data',
    '\\mozilla\\firefox\\profiles',
    '\\bravesoftware\\brave-browser\\user data',
    '\\chromium\\user data',
  ];
  return forbiddenSegments.some((seg) => resolved.includes(seg));
}

export function hasPersistedCookieDatabase(profileDir) {
  if (!profileDir || typeof profileDir !== 'string') return false;
  const candidates = [
    path.join(profileDir, 'Default', 'Network', 'Cookies'),
    path.join(profileDir, 'Default', 'Cookies'),
  ];
  return candidates.some((p) => {
    try {
      return fs.existsSync(p);
    } catch {
      return false;
    }
  });
}

function isLoopbackWsUrl(wsUrl) {
  if (!wsUrl || typeof wsUrl !== 'string') return false;
  try {
    const u = new URL(wsUrl);
    return u.protocol === 'ws:' && u.hostname === '127.0.0.1' && Boolean(u.port);
  } catch {
    return false;
  }
}

function emitJson(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

function readStdinAll() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    process.stdin.on('data', (c) => chunks.push(c));
    process.stdin.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    process.stdin.on('error', reject);
  });
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

/** 轻量零依赖 CDP WebSocket 客户端（复用 Node 内置 WebSocket）。 */
class CdpClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.ws = null;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
  }

  async connect(timeoutMs = 15000) {
    const ws = new WebSocket(this.wsUrl);
    this.ws = ws;
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('cdp_connect_timeout')), timeoutMs);
      ws.addEventListener('open', () => {
        clearTimeout(timer);
        resolve();
      });
      ws.addEventListener('error', (ev) => {
        clearTimeout(timer);
        reject(new Error(`cdp_ws_error: ${ev?.message || 'connection failed'}`));
      });
    });

    ws.addEventListener('message', (ev) => {
      let msg;
      try {
        msg = JSON.parse(String(ev.data));
      } catch {
        return;
      }
      if (msg.id !== undefined) {
        const entry = this.pending.get(msg.id);
        if (entry) {
          this.pending.delete(msg.id);
          if (msg.error) {
            entry.reject(new Error(`cdp_error(${msg.error.code}): ${msg.error.message}`));
          } else {
            entry.resolve(msg.result ?? {});
          }
        }
      } else if (msg.method) {
        const key = `${msg.sessionId || ''}::${msg.method}`;
        const fns = this.listeners.get(key) || [];
        for (const fn of fns) {
          try {
            fn(msg.params || {});
          } catch {
            // ignore listener errors
          }
        }
      }
    });

    ws.addEventListener('close', () => {
      for (const [, entry] of this.pending) {
        entry.reject(new Error('cdp_connection_closed'));
      }
      this.pending.clear();
    });
  }

  send(method, params = {}, sessionId = undefined) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return Promise.reject(new Error('cdp_not_connected'));
    }
    const id = this.nextId++;
    const payload = sessionId ? { id, method, params, sessionId } : { id, method, params };
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify(payload));
    });
  }

  on(method, fn, sessionId = '') {
    const key = `${sessionId}::${method}`;
    const list = this.listeners.get(key) || [];
    list.push(fn);
    this.listeners.set(key, list);
  }

  close() {
    try {
      this.ws?.close();
    } catch {
      // ignore
    }
  }
}

export const DISABLED_ISOLATION_FEATURES = [
  'msEdgeAutoSignIn',
  'msImplicitSignIn',
  'msExplicitSignIn',
  'msAccountConsistency',
  'msEdgeSync',
  'EdgeAutoSignIn',
  'SigninIntercept',
  'AutofillServerCommunication',
  'SyncPromo',
].join(',');

export function buildLaunchArgs(profileDir, headed, startUrl) {
  const args = [
    `--user-data-dir=${profileDir}`,
    '--remote-debugging-port=0',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-sync',
    `--disable-features=${DISABLED_ISOLATION_FEATURES}`,
    '--disable-component-update',
    '--password-store=basic',
    '--disable-background-networking',
    '--disable-extensions',
    '--disable-default-apps',
    '--no-service-autorun',
    '--deny-permission-prompts',
    '--window-size=1280,840',
  ];
  if (!headed) {
    args.push('--headless=new', '--disable-gpu', '--mute-audio');
  }
  args.push(startUrl);
  return args;
}

/**
 * 在隔离 Profile 的 Default\Preferences 中显式禁用账号自动签入、云同步与密码管理器；
 * 仅合并隔离偏好字段，不触碰 B 站自身 Cookie 持久化文件。
 */
export function ensureIsolatedProfilePreferences(profileDir) {
  if (isRealBrowserProfileDir(profileDir)) {
    throw new Error('real_browser_profile_forbidden');
  }
  const defaultDir = path.join(profileDir, 'Default');
  fs.mkdirSync(defaultDir, { recursive: true });
  const prefsPath = path.join(defaultDir, 'Preferences');

  let prefs = {};
  if (fs.existsSync(prefsPath)) {
    try {
      const rawPrefs = fs.readFileSync(prefsPath, 'utf8').replace(/^\uFEFF/, '');
      const parsed = JSON.parse(rawPrefs);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        prefs = parsed;
      }
    } catch {
      prefs = {};
    }
  }

  prefs.signin = {
    ...(prefs.signin && typeof prefs.signin === 'object' ? prefs.signin : {}),
    allowed: false,
    allowed_on_next_startup: false,
  };
  prefs.browser = {
    ...(prefs.browser && typeof prefs.browser === 'object' ? prefs.browser : {}),
    has_seen_welcome_page: true,
    signin: {
      ...(prefs.browser?.signin && typeof prefs.browser.signin === 'object' ? prefs.browser.signin : {}),
      allowed: false,
    },
  };
  prefs.sync = {
    ...(prefs.sync && typeof prefs.sync === 'object' ? prefs.sync : {}),
    disabled: true,
  };
  prefs.credentials_enable_service = false;
  prefs.profile = {
    ...(prefs.profile && typeof prefs.profile === 'object' ? prefs.profile : {}),
    password_manager_enabled: false,
  };

  fs.writeFileSync(prefsPath, JSON.stringify(prefs, null, 2), 'utf8');
  return prefsPath;
}

function launchChromium(executablePath, profileDir, headed, startUrl, timeoutMs = 25000) {
  ensureIsolatedProfilePreferences(profileDir);
  return new Promise((resolve, reject) => {
    const args = buildLaunchArgs(profileDir, headed, startUrl);
    const proc = spawn(executablePath, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: !headed,
    });

    let settled = false;
    let stderrBuf = '';
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        try { proc.kill(); } catch { /* ignore */ }
        reject(new Error(`browser_launch_timeout: ${stderrBuf.slice(-300)}`));
      }
    }, timeoutMs);

    proc.stderr.on('data', (chunk) => {
      const text = chunk.toString('utf8');
      stderrBuf += text;
      const m = stderrBuf.match(/DevTools listening on (ws:\/\/127\.0\.0\.1:\d+\/devtools\/browser\/[^\s]+)/);
      if (m && !settled) {
        settled = true;
        clearTimeout(timer);
        resolve({ proc, wsUrl: m[1] });
      }
    });

    proc.on('error', (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`browser_spawn_error: ${err.message}`));
      }
    });

    proc.on('exit', (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`browser_exited_early(${code}): ${stderrBuf.slice(-300)}`));
      }
    });
  });
}

export function shouldRecordBlockedNavigation(frameId, mainFrameId) {
  if (!frameId || !mainFrameId) return true;
  return frameId === mainFrameId;
}

async function openIsolatedPage(cdp, allowLoopback) {
  // background: true 确保复用到活跃扫码窗口时绝不抢焦点、不把浏览器窗弹到前台
  const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank', background: true });
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  await cdp.send('Page.enable', {}, sessionId);
  await cdp.send('Runtime.enable', {}, sessionId);
  await cdp.send('DOM.enable', {}, sessionId);
  await cdp.send('Network.enable', {}, sessionId);

  let mainFrameId = targetId;
  try {
    const { frameTree } = await cdp.send('Page.getFrameTree', {}, sessionId);
    if (frameTree?.frame?.id) {
      mainFrameId = frameTree.frame.id;
    }
  } catch {
    // fallback to targetId
  }

  const state = {
    blockedUrl: null,
    lastDocStatus: 200,
    loadResolved: null,
    mainFrameId,
  };

  await cdp.send(
    'Fetch.enable',
    {
      patterns: [{ urlPattern: '*', resourceType: 'Document', requestStage: 'Request' }],
    },
    sessionId,
  );

  cdp.on(
    'Fetch.requestPaused',
    async (params) => {
      const reqUrl = params?.request?.url || '';
      if (isAllowedDocumentUrl(reqUrl, allowLoopback)) {
        try {
          await cdp.send('Fetch.continueRequest', { requestId: params.requestId }, sessionId);
        } catch {
          // ignore
        }
      } else {
        // 仅主文档（顶级跳转）非白名单才判定页面导航被拦截；
        // 页面内嵌的非白名单子 iframe（如 B 站官方 s1.hdslb.com 统计/组件 iframe）静默 failRequest 阻断加载，绝不误杀主流程。
        if (shouldRecordBlockedNavigation(params?.frameId, mainFrameId)) {
          state.blockedUrl = reqUrl;
        }
        try {
          await cdp.send(
            'Fetch.failRequest',
            { requestId: params.requestId, errorReason: 'BlockedByClient' },
            sessionId,
          );
        } catch {
          // ignore
        }
      }
    },
    sessionId,
  );

  cdp.on(
    'Network.responseReceived',
    (params) => {
      if (
        params?.type === 'Document' &&
        params?.response?.status &&
        shouldRecordBlockedNavigation(params?.frameId, mainFrameId)
      ) {
        state.lastDocStatus = params.response.status;
      }
    },
    sessionId,
  );

  return { targetId, sessionId, state };
}

async function navigateAndWait(cdp, page, url, timeoutMs = 20000, { domContentLoadedOnly = false, settleMs = 600 } = {}) {
  const waitEvent = domContentLoadedOnly ? 'Page.domContentEventFired' : 'Page.loadEventFired';
  const loadPromise = new Promise((resolve) => {
    let done = false;
    const finish = () => {
      if (!done) {
        done = true;
        resolve();
      }
    };
    cdp.on(waitEvent, finish, page.sessionId);
    setTimeout(finish, timeoutMs);
  });

  const navRes = await cdp.send('Page.navigate', { url }, page.sessionId);
  if (navRes?.errorText && navRes.errorText !== 'net::ERR_ABORTED') {
    if (page.state.blockedUrl) {
      return { ok: false, error_code: 'bili_host_not_allowed', error_message: `Blocked navigation to ${page.state.blockedUrl}` };
    }
    return { ok: false, error_code: 'navigation_failed', error_message: navRes.errorText };
  }
  await loadPromise;
  if (settleMs > 0) {
    await sleep(settleMs);
  }

  if (page.state.blockedUrl) {
    return { ok: false, error_code: 'bili_host_not_allowed', error_message: `Blocked navigation to ${page.state.blockedUrl}` };
  }
  return { ok: true, http_status: page.state.lastDocStatus };
}

async function evalJson(cdp, sessionId, expression) {
  const res = await cdp.send(
    'Runtime.evaluate',
    {
      expression,
      awaitPromise: true,
      returnByValue: true,
    },
    sessionId,
  );
  if (res?.exceptionDetails) {
    const desc = res.exceptionDetails?.exception?.description || res.exceptionDetails?.text || 'eval_exception';
    throw new Error(desc);
  }
  return res?.result?.value;
}

async function detectCaptchaInPage(cdp, sessionId) {
  return Boolean(
    await evalJson(
      cdp,
      sessionId,
      `(() => {
        const selectors = [
          '.geetest_holder',
          '.geetest_panel',
          '.geetest_widget',
          '.bili-mini-captcha',
          '[class*="geetest"]',
          'iframe[src*="geetest"]',
          '[data-xiansi-captcha="true"]'
        ];
        for (const sel of selectors) {
          const el = document.querySelector(sel);
          if (el) return true;
        }
        const text = (document.body && document.body.innerText) || '';
        return text.includes('请完成安全验证') || text.includes('访问权限不足') || text.includes('验证码拦截');
      })()`,
    ),
  );
}

function checkRiskResponse(httpStatus, body) {
  const apiCode = typeof body?.code === 'number' ? body.code : null;
  const hasVoucher = Boolean(body?.data?.v_voucher);
  if (httpStatus === 412 || apiCode === -352 || apiCode === -412 || hasVoucher) {
    return {
      ok: false,
      api_code: apiCode,
      http_status: httpStatus,
      captcha_detected: hasVoucher,
      error_code: 'bili_risk_control',
      error_message: `Bilibili risk control triggered (http=${httpStatus}, api_code=${apiCode ?? 'none'})`,
    };
  }
  return null;
}

async function inPageFetchJson(cdp, sessionId, url, options = {}, timeoutMs = 10000) {
  const expr = `(async () => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), ${Math.max(1000, Number(timeoutMs) || 10000)});
    try {
      const resp = await fetch(${JSON.stringify(url)}, { ...${JSON.stringify({ credentials: 'include', ...options })}, signal: controller.signal });
      const text = await resp.text();
      let json = null;
      try { json = JSON.parse(text); } catch {}
      return { status: resp.status, json, text: text.slice(0, 500) };
    } finally {
      clearTimeout(timer);
    }
  })()`;
  return await evalJson(cdp, sessionId, expr);
}

async function getBiliCsrf(cdp, sessionId) {
  const { cookies } = await cdp.send('Network.getCookies', {}, sessionId);
  const c = (cookies || []).find((x) => x.name === 'bili_jct');
  return c?.value || '';
}

function resolveApiUrl(targetUrl, allowLoopback, prodUrl, testPath) {
  const u = new URL(targetUrl);
  if (allowLoopback && isLoopbackHost(u.hostname)) {
    return `${u.origin}${testPath}`;
  }
  return prodUrl;
}

async function tryLoginStatusOnExistingTab(cdp, req) {
  try {
    const { targetInfos } = await cdp.send('Target.getTargets');
    const candidate = (targetInfos || []).find(
      (t) =>
        t?.type === 'page' &&
        typeof t.url === 'string' &&
        t.url.startsWith('http') &&
        isAllowedDocumentUrl(t.url, req.allow_loopback_for_test),
    );
    if (!candidate) return null;

    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId: candidate.targetId, flatten: true });
    try {
      await cdp.send('Runtime.enable', {}, sessionId);
      const navApiUrl = resolveApiUrl(
        req.target_url,
        req.allow_loopback_for_test,
        'https://api.bilibili.com/x/web-interface/nav',
        '/x/web-interface/nav',
      );
      const resp = await inPageFetchJson(cdp, sessionId, navApiUrl, {}, 6000);
      const risk = checkRiskResponse(resp.status, resp.json);
      if (risk) return risk;
      if (!resp.json || typeof resp.json.code !== 'number') {
        return null;
      }
      if (resp.json.code === 0 && resp.json.data?.isLogin) {
        return {
          ok: true,
          logged_in: true,
          mid: Number(resp.json.data.mid) || null,
          username: String(resp.json.data.uname || ''),
        };
      }
      return { ok: true, logged_in: false, mid: null, username: null };
    } finally {
      try {
        await cdp.send('Target.detachFromTarget', { sessionId });
      } catch {
        // ignore
      }
    }
  } catch {
    return null;
  }
}

async function handleLoginStatus(cdp, page, req) {
  // 仅等待 DOMContentLoaded（上限 8s），避免 www.bilibili.com 大量图片/外链拖慢 load 事件导致超时
  const nav = await navigateAndWait(cdp, page, req.target_url, 8000, { domContentLoadedOnly: true, settleMs: 150 });
  if (!nav.ok) return nav;
  if (nav.http_status === 412) {
    return { ok: false, http_status: 412, error_code: 'bili_risk_control', error_message: 'HTTP 412 on home page' };
  }
  if (await detectCaptchaInPage(cdp, page.sessionId)) {
    return { ok: false, captcha_detected: true, error_code: 'bili_risk_control', error_message: 'Captcha detected on page' };
  }

  const navApiUrl = resolveApiUrl(
    req.target_url,
    req.allow_loopback_for_test,
    'https://api.bilibili.com/x/web-interface/nav',
    '/x/web-interface/nav',
  );
  const resp = await inPageFetchJson(cdp, page.sessionId, navApiUrl, {}, 6000);
  const risk = checkRiskResponse(resp.status, resp.json);
  if (risk) return risk;

  if (!resp.json || typeof resp.json.code !== 'number') {
    return { ok: false, error_code: 'nav_invalid_response', error_message: 'Unable to parse Bilibili nav response' };
  }
  if (resp.json.code === 0 && resp.json.data?.isLogin) {
    return {
      ok: true,
      logged_in: true,
      mid: Number(resp.json.data.mid) || null,
      username: String(resp.json.data.uname || ''),
    };
  }
  return { ok: true, logged_in: false, mid: null, username: null };
}

async function handleFeedList(cdp, page, req) {
  const nav = await navigateAndWait(cdp, page, req.target_url);
  if (!nav.ok) return nav;
  if (nav.http_status === 412) {
    return { ok: false, http_status: 412, error_code: 'bili_risk_control', error_message: 'HTTP 412 on feed page' };
  }
  if (await detectCaptchaInPage(cdp, page.sessionId)) {
    return { ok: false, captcha_detected: true, error_code: 'bili_risk_control', error_message: 'Captcha detected on feed page' };
  }

  const limit = Math.max(1, Math.min(50, Number(req.payload?.limit) || 20));
  const apiUrl = resolveApiUrl(
    req.target_url,
    req.allow_loopback_for_test,
    'https://api.bilibili.com/x/polymer/web-dynamic/v1/feed/all?type=all',
    '/x/polymer/web-dynamic/v1/feed/all?type=all',
  );
  const resp = await inPageFetchJson(cdp, page.sessionId, apiUrl);
  const risk = checkRiskResponse(resp.status, resp.json);
  if (risk) return risk;

  if (!resp.json || resp.json.code !== 0) {
    return {
      ok: false,
      api_code: resp.json?.code ?? null,
      error_code: resp.json?.code === -101 ? 'login_required' : 'feed_list_failed',
      error_message: resp.json?.message || `HTTP ${resp.status}`,
    };
  }

  const rawItems = Array.isArray(resp.json.data?.items) ? resp.json.data.items : [];
  const items = rawItems.slice(0, limit).map((it) => {
    const author = it?.modules?.module_author || {};
    const dyn = it?.modules?.module_dynamic || {};
    const archive = dyn?.major?.archive || {};
    const descText = dyn?.desc?.text || archive?.title || '';
    const pubTs = Number(author.pub_ts);
    return {
      dynamic_id: String(it.id_str || it.dynamic_id || ''),
      author_mid: Number(author.mid || it.author_mid || 0),
      author_name: String(author.name || it.author_name || ''),
      text: String(descText || it.text || ''),
      bvid: archive.bvid || it.bvid || null,
      published_at: Number.isFinite(pubTs) && pubTs > 0 ? new Date(pubTs * 1000).toISOString() : (it.published_at || null),
    };
  });

  return { ok: true, items };
}

async function handleLike(cdp, page, req) {
  const nav = await navigateAndWait(cdp, page, req.target_url);
  if (!nav.ok) return nav;
  if (nav.http_status === 412) return { ok: false, http_status: 412, error_code: 'bili_risk_control', error_message: 'HTTP 412' };
  if (await detectCaptchaInPage(cdp, page.sessionId)) {
    return { ok: false, captcha_detected: true, error_code: 'bili_risk_control', error_message: 'Captcha detected' };
  }

  const csrf = await getBiliCsrf(cdp, page.sessionId);
  if (!csrf && !req.allow_loopback_for_test) {
    return { ok: false, error_code: 'login_required', error_message: 'Missing bili_jct cookie; please scan QR code to log in first' };
  }
  const bvid = String(req.payload?.bvid || '');
  const apiUrl = resolveApiUrl(
    req.target_url,
    req.allow_loopback_for_test,
    'https://api.bilibili.com/x/web-interface/archive/like',
    '/x/web-interface/archive/like',
  );
  const form = new URLSearchParams({ bvid, like: '1', csrf }).toString();
  const resp = await inPageFetchJson(cdp, page.sessionId, apiUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: form,
  });
  const risk = checkRiskResponse(resp.status, resp.json);
  if (risk) return risk;
  if (!resp.json || resp.json.code !== 0) {
    return { ok: false, api_code: resp.json?.code ?? null, error_code: 'like_failed', error_message: resp.json?.message || `HTTP ${resp.status}` };
  }
  return { ok: true, target_id: bvid, resource_url: req.target_url };
}

async function handleFollow(cdp, page, req) {
  const nav = await navigateAndWait(cdp, page, req.target_url);
  if (!nav.ok) return nav;
  if (nav.http_status === 412) return { ok: false, http_status: 412, error_code: 'bili_risk_control', error_message: 'HTTP 412' };
  if (await detectCaptchaInPage(cdp, page.sessionId)) {
    return { ok: false, captcha_detected: true, error_code: 'bili_risk_control', error_message: 'Captcha detected' };
  }

  const csrf = await getBiliCsrf(cdp, page.sessionId);
  if (!csrf && !req.allow_loopback_for_test) {
    return { ok: false, error_code: 'login_required', error_message: 'Missing bili_jct cookie; please scan QR code to log in first' };
  }
  const mid = String(req.payload?.mid || '');
  const apiUrl = resolveApiUrl(
    req.target_url,
    req.allow_loopback_for_test,
    'https://api.bilibili.com/x/relation/modify',
    '/x/relation/modify',
  );
  const form = new URLSearchParams({ fid: mid, act: '1', re_src: '11', csrf }).toString();
  const resp = await inPageFetchJson(cdp, page.sessionId, apiUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: form,
  });
  const risk = checkRiskResponse(resp.status, resp.json);
  if (risk) return risk;
  if (!resp.json || resp.json.code !== 0) {
    return { ok: false, api_code: resp.json?.code ?? null, error_code: 'follow_failed', error_message: resp.json?.message || `HTTP ${resp.status}` };
  }
  return { ok: true, target_id: mid, resource_url: req.target_url };
}

async function handleCommentPost(cdp, page, req) {
  const nav = await navigateAndWait(cdp, page, req.target_url);
  if (!nav.ok) return nav;
  if (nav.http_status === 412) return { ok: false, http_status: 412, error_code: 'bili_risk_control', error_message: 'HTTP 412' };
  if (await detectCaptchaInPage(cdp, page.sessionId)) {
    return { ok: false, captcha_detected: true, error_code: 'bili_risk_control', error_message: 'Captcha detected' };
  }

  const csrf = await getBiliCsrf(cdp, page.sessionId);
  if (!csrf && !req.allow_loopback_for_test) {
    return { ok: false, error_code: 'login_required', error_message: 'Missing bili_jct cookie; please scan QR code to log in first' };
  }
  const bvid = String(req.payload?.bvid || '');
  const content = String(req.payload?.content || '');

  let oid = await evalJson(cdp, page.sessionId, 'window.__INITIAL_STATE__?.aid || window.__INITIAL_STATE__?.videoData?.aid || null');
  if (!oid) {
    const viewUrl = resolveApiUrl(
      req.target_url,
      req.allow_loopback_for_test,
      `https://api.bilibili.com/x/web-interface/view?bvid=${encodeURIComponent(bvid)}`,
      `/x/web-interface/view?bvid=${encodeURIComponent(bvid)}`,
    );
    const viewResp = await inPageFetchJson(cdp, page.sessionId, viewUrl);
    const viewRisk = checkRiskResponse(viewResp.status, viewResp.json);
    if (viewRisk) return viewRisk;
    oid = viewResp.json?.data?.aid;
  }
  if (!oid) {
    return { ok: false, error_code: 'comment_oid_not_found', error_message: `Could not resolve aid for ${bvid}` };
  }

  const apiUrl = resolveApiUrl(
    req.target_url,
    req.allow_loopback_for_test,
    'https://api.bilibili.com/x/v2/reply/add',
    '/x/v2/reply/add',
  );
  const form = new URLSearchParams({ type: '1', oid: String(oid), message: content, csrf }).toString();
  const resp = await inPageFetchJson(cdp, page.sessionId, apiUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: form,
  });
  const risk = checkRiskResponse(resp.status, resp.json);
  if (risk) return risk;
  if (!resp.json || resp.json.code !== 0) {
    return { ok: false, api_code: resp.json?.code ?? null, error_code: 'comment_post_failed', error_message: resp.json?.message || `HTTP ${resp.status}` };
  }
  const rpid = resp.json?.data?.rpid_str || String(resp.json?.data?.rpid || bvid);
  return { ok: true, target_id: rpid, resource_url: req.target_url };
}

async function handleDynamicPost(cdp, page, req) {
  const nav = await navigateAndWait(cdp, page, req.target_url);
  if (!nav.ok) return nav;
  if (nav.http_status === 412) return { ok: false, http_status: 412, error_code: 'bili_risk_control', error_message: 'HTTP 412' };
  if (await detectCaptchaInPage(cdp, page.sessionId)) {
    return { ok: false, captcha_detected: true, error_code: 'bili_risk_control', error_message: 'Captcha detected' };
  }

  const csrf = await getBiliCsrf(cdp, page.sessionId);
  if (!csrf && !req.allow_loopback_for_test) {
    return { ok: false, error_code: 'login_required', error_message: 'Missing bili_jct cookie; please scan QR code to log in first' };
  }
  const content = String(req.payload?.content || '');
  const apiUrl = resolveApiUrl(
    req.target_url,
    req.allow_loopback_for_test,
    `https://api.bilibili.com/x/dynamic/feed/create/dyn?csrf=${encodeURIComponent(csrf)}`,
    `/x/dynamic/feed/create/dyn?csrf=${encodeURIComponent(csrf)}`,
  );
  const resp = await inPageFetchJson(cdp, page.sessionId, apiUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      dyn_req: {
        content: {
          contents: [{ raw_text: content, type: 1, biz_id: '' }],
        },
        scene: 1,
      },
    }),
  });
  const risk = checkRiskResponse(resp.status, resp.json);
  if (risk) return risk;
  if (!resp.json || resp.json.code !== 0) {
    return { ok: false, api_code: resp.json?.code ?? null, error_code: 'dynamic_post_failed', error_message: resp.json?.message || `HTTP ${resp.status}` };
  }
  const dynId = String(resp.json?.data?.dyn_id_str || resp.json?.data?.dyn_id || '');
  return { ok: true, target_id: dynId, resource_url: dynId ? `https://t.bilibili.com/${dynId}` : req.target_url };
}

async function handleCoin(cdp, page, req) {
  const nav = await navigateAndWait(cdp, page, req.target_url);
  if (!nav.ok) return nav;
  if (nav.http_status === 412) return { ok: false, http_status: 412, error_code: 'bili_risk_control', error_message: 'HTTP 412' };
  if (await detectCaptchaInPage(cdp, page.sessionId)) {
    return { ok: false, captcha_detected: true, error_code: 'bili_risk_control', error_message: 'Captcha detected' };
  }

  const csrf = await getBiliCsrf(cdp, page.sessionId);
  if (!csrf && !req.allow_loopback_for_test) {
    return { ok: false, error_code: 'login_required', error_message: 'Missing bili_jct cookie; please scan QR code to log in first' };
  }
  const bvid = String(req.payload?.bvid || '');
  const count = Math.max(1, Math.min(2, Number(req.payload?.count) || 1));
  const alsoLike = req.payload?.also_like ? '1' : '0';
  const apiUrl = resolveApiUrl(
    req.target_url,
    req.allow_loopback_for_test,
    'https://api.bilibili.com/x/web-interface/coin/add',
    '/x/web-interface/coin/add',
  );
  const form = new URLSearchParams({ bvid, multiply: String(count), select_like: alsoLike, csrf }).toString();
  const resp = await inPageFetchJson(cdp, page.sessionId, apiUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: form,
  });
  const risk = checkRiskResponse(resp.status, resp.json);
  if (risk) return risk;
  if (!resp.json || resp.json.code !== 0) {
    return { ok: false, api_code: resp.json?.code ?? null, error_code: 'coin_failed', error_message: resp.json?.message || `HTTP ${resp.status}` };
  }
  return { ok: true, target_id: bvid, resource_url: req.target_url };
}

async function handleUploadDraft(cdp, page, req) {
  const payload = req.payload || {};
  const videoPath = String(payload.video_path || '');
  if (!videoPath || !fs.existsSync(videoPath)) {
    return { ok: false, error_code: 'video_file_not_found', error_message: `Video file not found: ${videoPath}` };
  }

  const nav = await navigateAndWait(cdp, page, req.target_url);
  if (!nav.ok) return nav;
  if (nav.http_status === 412) return { ok: false, http_status: 412, error_code: 'bili_risk_control', error_message: 'HTTP 412' };
  if (await detectCaptchaInPage(cdp, page.sessionId)) {
    return { ok: false, captcha_detected: true, error_code: 'bili_risk_control', error_message: 'Captcha detected' };
  }

  // 1. 绑定视频文件与可选封面文件（通过 CDP DOM.setFileInputFiles，零键鼠注入）
  const { root } = await cdp.send('DOM.getDocument', { depth: -1, pierce: true }, page.sessionId);
  const videoInput = await cdp.send(
    'DOM.querySelector',
    { nodeId: root.nodeId, selector: 'input[type="file"][accept*="video"], input[type="file"][accept*="mp4"], input[type="file"]' },
    page.sessionId,
  );
  if (videoInput?.nodeId) {
    await cdp.send('DOM.setFileInputFiles', { nodeId: videoInput.nodeId, files: [path.resolve(videoPath)] }, page.sessionId);
  }

  if (payload.cover_path && fs.existsSync(payload.cover_path)) {
    const coverInput = await cdp.send(
      'DOM.querySelector',
      { nodeId: root.nodeId, selector: 'input[type="file"][accept*="image"], input[data-xiansi-cover="true"]' },
      page.sessionId,
    );
    if (coverInput?.nodeId) {
      await cdp.send('DOM.setFileInputFiles', { nodeId: coverInput.nodeId, files: [path.resolve(payload.cover_path)] }, page.sessionId);
    }
  }

  // 2. 填写标题、简介、标签
  await evalJson(
    cdp,
    page.sessionId,
    `((data) => {
      const setVal = (el, val) => {
        if (!el) return;
        el.focus();
        if ('value' in el) {
          const proto = Object.getPrototypeOf(el);
          const desc = Object.getOwnPropertyDescriptor(proto, 'value');
          if (desc && desc.set) desc.set.call(el, val);
          else el.value = val;
        } else {
          el.textContent = val;
        }
        el.dispatchEvent(new Event('input', { bubbles: true }));
        el.dispatchEvent(new Event('change', { bubbles: true }));
      };
      const titleEl = document.querySelector('input[placeholder*="标题"], input[name="title"], [data-xiansi-title]');
      setVal(titleEl, data.title || '');
      const descEl = document.querySelector('textarea[placeholder*="简介"], .ql-editor, textarea[name="description"], [data-xiansi-description]');
      setVal(descEl, data.description || '');
      const tagEl = document.querySelector('input[placeholder*="标签"], input[name="tags"], [data-xiansi-tags]');
      if (tagEl && Array.isArray(data.tags)) {
        setVal(tagEl, data.tags.join(','));
      }
      return true;
    })(${JSON.stringify({ title: payload.title || '', description: payload.description || '', tags: payload.tags || [] })})`,
  );

  // 3. 强制勾选「人工智能合成技术」创作声明并做 DOM 强断言
  const aiLabel = String(payload.ai_disclosure_label || '该视频使用人工智能合成技术');
  const aiDom = await evalJson(
    cdp,
    page.sessionId,
    `((labelText) => {
      const keywords = [labelText, '人工智能合成技术', '人工智能合成'];
      const matchesText = (txt) => keywords.some((k) => k && txt.includes(k));

      let checkbox = document.querySelector('input[type="checkbox"][data-xiansi-ai-disclosure]');
      if (!checkbox) {
        const labels = Array.from(document.querySelectorAll('label, .check-box, .bcc-checkbox, [role="checkbox"]'));
        for (const el of labels) {
          const t = (el.textContent || '').trim();
          if (!matchesText(t)) continue;
          const inner = el.matches('input[type="checkbox"]') ? el : el.querySelector('input[type="checkbox"]');
          if (inner) {
            checkbox = inner;
            break;
          }
          if (el.getAttribute('role') === 'checkbox') {
            el.scrollIntoView({ block: 'center' });
            if (el.getAttribute('aria-checked') !== 'true') el.click();
            return { found: true, checked: el.getAttribute('aria-checked') === 'true' };
          }
        }
      }
      if (!checkbox) return { found: false, checked: false };
      checkbox.scrollIntoView({ block: 'center' });
      if (!checkbox.checked) {
        checkbox.click();
      }
      return { found: true, checked: Boolean(checkbox.checked) };
    })(${JSON.stringify(aiLabel)})`,
  );

  // 4. 留证截图
  let screenshotPath = payload.evidence_screenshot_path ? path.resolve(String(payload.evidence_screenshot_path)) : '';
  let screenshotBytes = 0;
  if (screenshotPath) {
    fs.mkdirSync(path.dirname(screenshotPath), { recursive: true });
    const shot = await cdp.send('Page.captureScreenshot', { format: 'png' }, page.sessionId);
    if (shot?.data) {
      const buf = Buffer.from(shot.data, 'base64');
      fs.writeFileSync(screenshotPath, buf);
      screenshotBytes = buf.length;
    }
  }

  if (!aiDom?.found || !aiDom?.checked) {
    return {
      ok: false,
      ai_disclosure_found: Boolean(aiDom?.found),
      ai_disclosure_checked: Boolean(aiDom?.checked),
      ai_disclosure_screenshot_path: screenshotPath || null,
      ai_disclosure_screenshot_bytes: screenshotBytes,
      error_code: !aiDom?.found ? 'ai_disclosure_control_missing' : 'ai_disclosure_not_checked',
      error_message: 'AI disclosure checkbox assertion failed; draft save aborted',
    };
  }

  // 5. 存草稿箱
  const draftResult = await evalJson(
    cdp,
    page.sessionId,
    `(async () => {
      const btn =
        document.querySelector('[data-xiansi-save-draft]') ||
        Array.from(document.querySelectorAll('button, .submit-draft, .draft-btn')).find((b) =>
          (b.textContent || '').includes('存草稿') || (b.textContent || '').includes('保存草稿')
        );
      if (btn) btn.click();
      await new Promise((r) => setTimeout(r, 400));
      const draftId =
        document.body?.dataset?.xiansiDraftId ||
        window.__XIANSI_DRAFT_ID__ ||
        ('DRAFT-' + Date.now());
      const draftUrl =
        document.body?.dataset?.xiansiDraftUrl ||
        window.__XIANSI_DRAFT_URL__ ||
        'https://member.bilibili.com/platform/upload-manager/article';
      return { clicked: Boolean(btn), draftId, draftUrl };
    })()`,
  );

  if (!draftResult?.clicked) {
    return {
      ok: false,
      ai_disclosure_found: true,
      ai_disclosure_checked: true,
      ai_disclosure_screenshot_path: screenshotPath || null,
      ai_disclosure_screenshot_bytes: screenshotBytes,
      error_code: 'save_draft_button_missing',
      error_message: 'Could not locate save-draft button on member upload page',
    };
  }

  return {
    ok: true,
    draft_id: String(draftResult.draftId),
    draft_url: String(draftResult.draftUrl),
    ai_disclosure_found: true,
    ai_disclosure_checked: true,
    ai_disclosure_screenshot_path: screenshotPath || null,
    ai_disclosure_screenshot_bytes: screenshotBytes,
  };
}

async function handlePublishDraft(cdp, page, req) {
  const draftId = String(req.payload?.draft_id || '');
  const nav = await navigateAndWait(cdp, page, req.target_url);
  if (!nav.ok) return nav;
  if (nav.http_status === 412) return { ok: false, http_status: 412, error_code: 'bili_risk_control', error_message: 'HTTP 412' };
  if (await detectCaptchaInPage(cdp, page.sessionId)) {
    return { ok: false, captcha_detected: true, error_code: 'bili_risk_control', error_message: 'Captcha detected' };
  }

  const pubRes = await evalJson(
    cdp,
    page.sessionId,
    `(async (draftId) => {
      const btn =
        document.querySelector(\`[data-xiansi-publish-draft="\${draftId}"]\`) ||
        document.querySelector('[data-xiansi-publish-draft]') ||
        Array.from(document.querySelectorAll('button, .submit-add')).find((b) => {
          const t = (b.textContent || '').trim();
          return t.includes('立即投稿') || t === '发布' || t.includes('发布稿件');
        });
      if (!btn) return { clicked: false };
      btn.click();
      await new Promise((r) => setTimeout(r, 400));
      return {
        clicked: true,
        resourceUrl: document.body?.dataset?.xiansiPublishedUrl || location.href,
      };
    })(${JSON.stringify(draftId)})`,
  );

  if (!pubRes?.clicked) {
    return { ok: false, error_code: 'publish_button_missing', error_message: `Could not locate publish button for draft ${draftId}` };
  }

  return {
    ok: true,
    target_id: draftId,
    resource_url: String(pubRes.resourceUrl || req.target_url),
  };
}

async function main() {
  const raw = (await readStdinAll()).trim();
  if (!raw) {
    emitJson({ ok: false, error_code: 'empty_request', error_message: 'Empty stdin request' });
    return;
  }

  let req;
  try {
    req = JSON.parse(raw);
  } catch (err) {
    emitJson({ ok: false, error_code: 'invalid_json', error_message: err.message });
    return;
  }

  const action = String(req.action || '').trim();
  const allowLoopback = Boolean(req.allow_loopback_for_test);
  const profileDir = String(req.profile_dir || '');
  const browserExe = String(req.browser_executable || '');

  if (isRealBrowserProfileDir(profileDir)) {
    emitJson({
      ok: false,
      error_code: 'real_browser_profile_forbidden',
      error_message: 'Refusing to touch real user browser profile directory',
    });
    return;
  }

  const urlCheck = isAllowedTargetUrl(req.target_url, allowLoopback);
  if (!urlCheck.allowed) {
    emitJson({
      ok: false,
      error_code: urlCheck.code,
      error_message: urlCheck.reason,
    });
    return;
  }
  req.target_url = urlCheck.url;

  const reuseWs = isLoopbackWsUrl(req.cdp_ws_url) ? req.cdp_ws_url : null;

  // 轻量化 login_status 快速路径：无活跃登录窗口且无持久化 Cookie 库时，零启动浏览器直接返回未登录
  if (action === 'login_status' && !reuseWs && !allowLoopback && !hasPersistedCookieDatabase(profileDir)) {
    emitJson({ ok: true, logged_in: false, mid: null, username: null, fast_path: true });
    return;
  }

  fs.mkdirSync(profileDir, { recursive: true });

  // login_start：弹出独立可视化持久化浏览器并确认 CDP 就绪开始导航后立刻返回 ok（不死等 load 事件）
  if (action === 'login_start') {
    const loginUrl = req.target_url;
    const { proc, wsUrl } = await launchChromium(browserExe, profileDir, true, loginUrl, 25000);
    emitJson({
      ok: true,
      qr_url: loginUrl,
      session_hint: '已在隔离平台浏览器打开 B 站扫码登录窗口，请使用小号亲手扫码登录；登录完成后请点击「刷新状态」。',
      cdp_ws_url: wsUrl,
      keep_alive: true,
    });

    await new Promise((resolve) => {
      proc.on('exit', resolve);
      process.on('SIGTERM', () => {
        try { proc.kill(); } catch { /* ignore */ }
        resolve();
      });
      process.on('SIGINT', () => {
        try { proc.kill(); } catch { /* ignore */ }
        resolve();
      });
    });
    return;
  }

  let launched = null;
  let cdp = null;
  let page = null;

  try {
    const wsUrl = reuseWs
      ? reuseWs
      : (launched = await launchChromium(browserExe, profileDir, false, 'about:blank')).wsUrl;

    cdp = new CdpClient(wsUrl);
    await cdp.connect();

    // 复用到活跃扫码窗口且仅查登录态时，优先附着已有 B 站标签静默查 nav 接口，零新建标签页、绝不弹前台窗口
    if (action === 'login_status' && reuseWs) {
      const quickRes = await tryLoginStatusOnExistingTab(cdp, req);
      if (quickRes) {
        emitJson(quickRes);
        return;
      }
    }

    page = await openIsolatedPage(cdp, allowLoopback);

    let result;
    switch (action) {
      case 'login_status':
        result = await handleLoginStatus(cdp, page, req);
        break;
      case 'feed_list':
        result = await handleFeedList(cdp, page, req);
        break;
      case 'like':
        result = await handleLike(cdp, page, req);
        break;
      case 'follow':
        result = await handleFollow(cdp, page, req);
        break;
      case 'comment_post':
        result = await handleCommentPost(cdp, page, req);
        break;
      case 'dynamic_post':
        result = await handleDynamicPost(cdp, page, req);
        break;
      case 'upload_draft':
      case 'video_upload_draft':
        result = await handleUploadDraft(cdp, page, req);
        break;
      case 'publish_draft':
      case 'video_publish':
        result = await handlePublishDraft(cdp, page, req);
        break;
      case 'coin':
        result = await handleCoin(cdp, page, req);
        break;
      default:
        result = { ok: false, error_code: 'unknown_action', error_message: `Unsupported action: ${action}` };
        break;
    }

    emitJson(result);
  } catch (err) {
    emitJson({
      ok: false,
      error_code: 'playwright_worker_error',
      error_message: err instanceof Error ? err.message : String(err),
    });
  } finally {
    if (cdp && page) {
      try {
        await cdp.send('Target.closeTarget', { targetId: page.targetId });
      } catch {
        // ignore
      }
    }
    if (cdp && launched) {
      try {
        await cdp.send('Browser.close');
      } catch {
        // ignore
      }
    }
    cdp?.close();
    if (launched) {
      try {
        if (!launched.proc.killed) launched.proc.kill();
      } catch {
        // ignore
      }
    }
  }
}

const isMainModule =
  Boolean(process.argv[1]) && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isMainModule) {
  main().catch((err) => {
    emitJson({
      ok: false,
      error_code: 'playwright_worker_error',
      error_message: err instanceof Error ? err.message : String(err),
    });
    process.exitCode = 1;
  });
}
