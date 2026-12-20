import { html, useState, useEffect, useRef, useCallback, useMemo } from './lib/html.js';
import { BrandMark, Icon } from './lib/icons.js';
import {
  APPROVALS,
  FINDINGS,
  FN,
  NAV,
  PHASE_LEVEL,
  PREVENTION_SCENARIOS,
  SCRIPT,
  STATES,
  STEP_FINDING,
  TENANTS,
  VIEW_FN,
  WHO_EVENT,
  createInitialDemoState,
} from './data/demoData.js';
import {
  SocApiClient,
  defaultBackendUrl,
  getSavedToken,
  saveConnectionSettings,
} from './lib/api.js';
import { LiveBanner, Toast } from './components/Common.js';
import { AccountNotice, AccountSwitcher, onboardingHref } from './components/AccountSwitcher.js';
import { buildFlowModel } from './components/AgentFlowDiagram.js';
import { InspectorDrawer } from './components/InspectorDrawer.js';
import { LandingSite } from './views/LandingSite.js';
import { OverviewView } from './views/OverviewView.js';
import { LiveOpsView } from './views/LiveOpsView.js';
import { PrealertView } from './views/PrealertView.js';
import { FindingsView } from './views/FindingsView.js';
import { IncidentsView } from './views/IncidentsView.js';
import { InvestigationView } from './views/InvestigationView.js';
import { AttackPathsView } from './views/AttackPathsView.js';
import { AssetDiscoveryView } from './views/AssetDiscoveryView.js';
import { PatchingView } from './views/PatchingView.js';
import { NetworkView } from './views/NetworkView.js';
import { BehaviourView } from './views/BehaviourView.js';
import { IdentityPathsView } from './views/IdentityPathsView.js';
import { AgentsView } from './views/AgentsView.js';
import { ApprovalsView } from './views/ApprovalsView.js';
import { LogsView } from './views/LogsView.js';
import { OnboardingView } from './views/OnboardingView.js';
import { WelcomeTour } from './views/WelcomeTour.js';
import { AuthScreen, TeamModal } from './views/AuthScreen.js';

// #console opens the app, #welcome the onboarding tour, #login / #setup / #invite=... auth screens; anything else is the landing site.
function modeFromHash() {
  const h = window.location.hash;
  if (h === '#console') return 'app';
  if (h === '#welcome') return 'tour';
  if (h === '#login' || h === '#setup' || h.startsWith('#invite=')) return 'auth';
  return 'site';
}

function inviteCodeFromHash() {
  const h = window.location.hash;
  return h.startsWith('#invite=') ? decodeURIComponent(h.slice(8)) : '';
}

const VIEW_TITLES = {
  overview: ['Security overview', 'Live posture across AWS, Azure, GCP and GitHub'],
  live: ['Live operations', 'Real-time agent & policy event stream'],
  prealert: ['Preemptive cyber defence', 'Work done before anything reaches the alert queue'],
  findings: ['Findings', 'Correlated weak signals and proactive security findings'],
  incidents: ['Incidents', 'Cases, alerts, and 90-day tenant history'],
  investigation: ['Investigation', 'Case choreography, evidence, containment, and closure'],
  patching: ['Patching', 'How every finding gets fixed, tested, approved and verified'],
  discovery: ['AI Asset Discovery', 'Continuous hybrid visibility across IT, Cloud, External, Identities, OT/IoT, AI & Data'],
  paths: ['Live Security Knowledge Graph & Attack Paths', 'Real-time Azure asset graph, MITRE ATT&CK patterns, choke points and crown-jewel chains'],
  network: ['Network defence', 'Flows, anomalies and enforcement from the internet edge to critical assets'],
  behaviour: ['Identity behaviour', 'What each person and service normally does in your Azure tenant, and what falls outside it'],
  identitypaths: ['Identity attack paths', 'Who can reach which weak asset: behaviour patterns, Azure roles and vulnerabilities joined into attack paths'],
  agents: ['Agents', 'Hub-and-spoke orchestrator, its long-lived agents and short-lived specialists'],
  approvals: ['Approvals', 'Agents propose, policy decides, people approve'],
  logs: ['Logs', 'Every agent, policy and analyst action, newest first'],
  onboarding: ['Cloud & logs', 'Connect cloud accounts, stream raw logs, and manage decoys & inventory'],
};

function cloneDemo(s) {
  return {
    ...s,
    requested: { ...s.requested },
    decided: { ...s.decided },
    agentStatus: { ...s.agentStatus },
    feed: [...s.feed],
    logs: [...s.logs],
    hist: [...s.hist],
    findings: s.findings.map((f) => ({ ...f })),
    approvals: [...s.approvals],
    audit: [...s.audit],
    telemetry: s.telemetry.map((t) => ({ ...t })),
    baselines: s.baselines.map((b) => ({ ...b })),
    intel: s.intel.map((i) => ({ ...i })),
    decoys: s.decoys.map((d) => ({ ...d })),
    moving: s.moving.map((m) => ({ ...m })),
  };
}

function advanceDemoState(prev, paused) {
  if (prev.step >= SCRIPT.length) return prev;
  const k = SCRIPT[prev.step];
  const next = cloneDemo(prev);
  const stepIdx = prev.step;
  next.step = stepIdx + 1;
  next.now = k.t;

  const pushLog = (level, comp, event, msg, f = '') => {
    next.logs.unshift({ n: next.logs.length + 1, ts: next.now, level, comp, event, msg, f });
  };
  const raise = (id) => {
    const fd = FINDINGS[id];
    next.findings.push({ id, ...fd });
    pushLog(fd.state === 'anomaly' ? 'WARN' : 'NOTICE', 'Findings', 'finding.raised', `${id} raised as ${STATES[fd.state].label.toLowerCase()}: ${fd.title}`, id);
  };
  const patch = (id, p) => {
    const f = next.findings.find((x) => x.id === id);
    if (!f) return;
    if (p.state && p.state !== f.state) {
      pushLog(p.state === 'resolved' ? 'INFO' : 'ALERT', 'Findings', 'finding.state_changed', `${id} moved from ${STATES[f.state].label.toLowerCase()} to ${STATES[p.state].label.toLowerCase()}`, id);
    }
    Object.assign(f, p);
  };
  const ask = (id) => {
    next.requested[id] = true;
    next.approvals.push({ id, ...APPROVALS[id] });
    pushLog('NOTICE', APPROVALS[id].by, 'approval.requested', `${id} requested: ${APPROVALS[id].title}`, APPROVALS[id].finding);
  };
  const logAct = (what, how, result, f) => {
    next.audit.unshift({ what, how, result, f });
    pushLog('INFO', 'Remediation Agent', 'action.executed', `${what}. ${how}. Result: ${result.toLowerCase()}.`, f);
  };
  const setRow = (list, name, p) => {
    const row = list.find((r) => r.name === name);
    if (row) Object.assign(row, p);
  };

  if (k.action === 'raise') raise(k.id);
  else if (k.action === 'kev_1031') {
    next.intel.unshift({ name: 'New actively exploited CVE', text: 'Matches the web server on portal-web-02.', status: 'Patch planned', ok: false });
    patch('F-1031', {
      title: 'Public web server runs a version with an actively exploited CVE',
      sources: 'Trivy, CISA KEV, EPSS',
      evidence: 'The CVE is listed in the CISA KEV catalogue, and the server is reachable from the internet.',
    });
  } else if (k.action === 'patch') patch(k.id, k.patch);
  else if (k.action === 'ask_1031') {
    ask('A-1');
    patch('F-1031', { action: 'Patch tested in staging. Production change is waiting for approval.' });
  } else if (k.action === 'moving') setRow(next.moving, k.row, { status: k.status });
  else if (k.action === 'lookalike') {
    raise('F-1037');
    next.intel.unshift({ name: 'Lookalike domain registered', text: 'One character from the corporate domain, with mail records.', status: 'Suspected targeting', ok: false });
  } else if (k.action === 'leak') {
    next.intel.unshift({ name: 'Staff credential in a leak feed', text: 'Matched to a developer account.', status: 'Reset needed', ok: false });
  } else if (k.action === 'dev_excess') {
    setRow(next.baselines, 'Developer account', { text: 'Holds an administrator role it has never used.', status: 'Excess privilege', ok: false });
  } else if (k.action === 'reset_1039') {
    logAct('Reset the leaked developer credential', 'Pre-approved by policy', 'Verified', 'F-1039');
    ask('A-2');
    ask('A-3');
    setRow(next.intel, 'Staff credential in a leak feed', { text: 'Matched to a developer account. Credential reset.', status: 'Handled', ok: true });
  } else if (k.action === 'ci_drift') {
    raise('F-1028');
    setRow(next.baselines, 'ci-deploy service account', { text: 'Normally reads 3 repositories. Read a fourth for the first time.', status: 'Drifting', ok: false });
  } else if (k.action === 'silent_entra') {
    setRow(next.telemetry, 'Entra ID sign-in logs', { status: 'Silent', ok: false });
  } else if (k.action === 'decoy_touch') {
    setRow(next.decoys, 'Decoy administrator credential', { text: 'Used from portal-web-01. No real user has a reason to.', status: 'Touched', ok: false });
  } else if (k.action === 'runtime_1042') {
    raise('F-1042');
    setRow(next.baselines, 'portal-web-01', { text: 'Started a shell and opened a new outbound connection.', status: 'Outside baseline', ok: false });
  } else if (k.action === 'suspect_1042') {
    patch('F-1042', {
      state: 'suspected',
      sources: 'Falco, decoy credential, VPC Flow Logs, CloudTrail',
      evidence: 'Four specialist agents and a decoy returned independent signals. No CVE or known indicator matches.',
      action: 'Waiting for the policy engine.',
    });
  } else if (k.action === 'policy_1042') {
    if (paused) {
      ask('A-5');
      patch('F-1042', { action: 'Containment is waiting for approval because autonomous actions are paused.' });
    } else {
      next.contained = true;
      ['Blocked the unfamiliar outbound address', 'Isolated portal-web-01', 'Revoked the application role session', 'Added a WAF rule as a virtual patch']
        .reverse()
        .forEach((w) => logAct(w, 'Pre-approved by policy', 'Verified', 'F-1042'));
      patch('F-1042', { action: 'Containment applied by policy. Waiting for an analyst to confirm the incident.' });
    }
  } else if (k.action === 'ask') ask(k.id);
  else if (k.action === 'entra_ok') setRow(next.telemetry, 'Entra ID sign-in logs', { status: 'Reporting', ok: true });

  const text = typeof k.text === 'function' ? k.text(paused, next) : k.text;
  pushLog(PHASE_LEVEL[k.phase] || 'INFO', k.who, WHO_EVENT[k.who] || 'agent.event', text, STEP_FINDING[stepIdx]);
  next.feed.unshift({ t: k.t, phase: k.phase, who: k.who, text });
  next.agentStatus[k.who] = { text, t: k.t };
  next.hist[next.step] = next.findings.filter((f) => f.state !== 'resolved').length;
  return next;
}

export function App() {
  const [mode, setMode] = useState(modeFromHash);
  const [view, setView] = useState('overview');
  const [findingFocus, setFindingFocus] = useState(null);
  const [theme, setTheme] = useState(() => {
    try {
      return localStorage.getItem('forewarn-theme') === 'light' ? 'light' : 'dark';
    } catch (e) {
      return 'dark';
    }
  });
  // The welcome tour has its own theme, light unless the reader switches it.
  const [tourTheme, setTourTheme] = useState(() => {
    try {
      return localStorage.getItem('forewarn-tour-theme') === 'dark' ? 'dark' : 'light';
    } catch (e) {
      return 'light';
    }
  });
  const [navCollapsed, setNavCollapsed] = useState(() => {
    try {
      return localStorage.getItem('forewarn-nav-collapsed') === '1';
    } catch (e) {
      return false;
    }
  });
  const [tenant, setTenant] = useState(() => {
    try {
      const t = localStorage.getItem('forewarn-tenant');
      return t === 't2' || t === 'live' ? t : 't1';
    } catch (e) {
      return 't1';
    }
  });

  // Demo simulation state
  const [demoState, setDemoState] = useState(() => createInitialDemoState(tenant === 'live' ? 't1' : tenant));
  const [demoPaused, setDemoPaused] = useState(false);
  const [simRunning, setSimRunning] = useState(false);
  const simAutoStarted = useRef(false);

  // Live backend state
  const [apiUrl, setApiUrl] = useState(defaultBackendUrl);
  const [apiToken, setApiToken] = useState(getSavedToken);
  const [liveData, setLiveData] = useState(null);
  const [liveOk, setLiveOk] = useState(false);
  const [liveErr, setLiveErr] = useState('');
  const [streamStatus, setStreamStatus] = useState('idle');
  const [syncing, setSyncing] = useState(false);
  const [liveCaseSel, setLiveCaseSel] = useState(null);

  // Onboarded accounts. accounts is null until the backend has answered once.
  const [accounts, setAccounts] = useState(null);
  const [accountsFailed, setAccountsFailed] = useState(false);
  const [accountId, setAccountId] = useState(() => {
    try {
      return localStorage.getItem('forewarn-account') || '';
    } catch (e) {
      return '';
    }
  });

  // Auth state (invite-only RBAC; activates once owner account is created or SOC_REQUIRE_AUTH=1)
  const [authState, setAuthState] = useState({ checked: false, setup_required: false, enforced: false, authenticated: false, user: null });
  const [authNotice, setAuthNotice] = useState('');
  const [authPrefillEmail, setAuthPrefillEmail] = useState('');
  const [teamOpen, setTeamOpen] = useState(false);
  const [inviteCode, setInviteCode] = useState(inviteCodeFromHash);

  // UI state
  const [drawer, setDrawer] = useState(null);
  const [cmdkOpen, setCmdkOpen] = useState(false);
  const [cmdkQuery, setCmdkQuery] = useState('');
  const [toastMsg, setToastMsg] = useState('');
  const [logSearchPrefill, setLogSearchPrefill] = useState('');
  const toastTimer = useRef(null);

  const isLive = tenant === 'live';
  const client = useMemo(() => new SocApiClient(apiUrl, apiToken), [apiUrl, apiToken]);

  const toast = useCallback((msg) => {
    setToastMsg(msg);
    clearTimeout(toastTimer.current);
    toastTimer.current = setTimeout(() => setToastMsg(''), 2600);
  }, []);

  // Theme application
  useEffect(() => {
    document.documentElement.dataset.theme = mode === 'tour' ? tourTheme : theme;
    try {
      localStorage.setItem('forewarn-theme', theme);
      localStorage.setItem('forewarn-tour-theme', tourTheme);
    } catch (e) {}
  }, [theme, tourTheme, mode]);

  // Remember whether the side navigation is collapsed
  useEffect(() => {
    try {
      localStorage.setItem('forewarn-nav-collapsed', navCollapsed ? '1' : '0');
    } catch (e) {}
  }, [navCollapsed]);

  // Hash navigation sync
  useEffect(() => {
    const onHash = () => {
      setMode(modeFromHash());
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  // Demo simulation timer
  useEffect(() => {
    if (mode !== 'app' || isLive) return;
    if (!simAutoStarted.current) {
      simAutoStarted.current = true;
      setSimRunning(true);
    }
  }, [mode, isLive]);

  useEffect(() => {
    if (!simRunning || mode !== 'app' || isLive) return;
    if (demoState.step >= SCRIPT.length) {
      setSimRunning(false);
      return;
    }
    const id = setInterval(() => {
      setDemoState((prev) => {
        if (prev.step >= SCRIPT.length) {
          setSimRunning(false);
          return prev;
        }
        return advanceDemoState(prev, demoPaused);
      });
    }, 2200);
    return () => clearInterval(id);
  }, [simRunning, mode, isLive, demoPaused, demoState.step]);

  const account = (accounts || []).find((a) => a.id === accountId) || null;
  const accountSub = account ? account.subscription_id : '';
  // A remembered account is not resolved until the account list has loaded; do not fetch everything meanwhile.
  const accountReady = !accountId || accounts !== null;

  const chooseAccount = useCallback((id) => {
    setAccountId(id);
    try {
      localStorage.setItem('forewarn-account', id);
    } catch (e) {}
  }, []);

  const refreshAccounts = useCallback(async () => {
    try {
      const r = await client.fetchAccounts();
      setAccounts(r.accounts || []);
      setAccountsFailed(false);
    } catch (e) {
      setAccounts((prev) => prev || []);
      setAccountsFailed(true);
    }
  }, [client]);

  useEffect(() => {
    if (mode !== 'app') return;
    refreshAccounts();
    const id = setInterval(refreshAccounts, 10000);
    window.addEventListener('focus', refreshAccounts);
    return () => {
      clearInterval(id);
      window.removeEventListener('focus', refreshAccounts);
    };
  }, [mode, refreshAccounts]);

  const refreshAuth = useCallback(async () => {
    try {
      const s = await client.authStatus();
      setAuthState({ checked: true, ...s });
    } catch (e) {
      setAuthState((prev) => ({ ...prev, checked: true }));
    }
  }, [client]);

  useEffect(() => {
    refreshAuth();
  }, [refreshAuth]);

  // Never show one account's records under another account's name
  const scopeRef = useRef(accountSub);
  useEffect(() => {
    if (scopeRef.current === accountSub) return;
    scopeRef.current = accountSub;
    setLiveData(null);
    setLiveCaseSel(null);
    setDrawer(null);
    setFindingFocus(null);
  }, [accountSub]);

  // Live backend snapshot + SSE stream
  const refreshLive = useCallback(
    async (caseOverride = undefined) => {
      if (!accountReady) return;
      try {
        const targetCase = caseOverride !== undefined ? caseOverride : liveCaseSel;
        const snap = await client.fetchSnapshot(targetCase, accountSub);
        if (scopeRef.current !== accountSub) return; // the user switched while this was loading
        setLiveData(snap);
        setLiveCaseSel(snap.caseSel);
        setLiveOk(true);
        setLiveErr('');
      } catch (e) {
        if (e && e.status === 401) {
          refreshAuth();
        }
        setLiveOk(false);
        setLiveErr(e.message || 'Unreachable');
      }
    },
    [client, liveCaseSel, accountSub, accountReady, refreshAuth]
  );

  useEffect(() => {
    if (mode !== 'app' || !isLive) {
      setStreamStatus('idle');
      return;
    }
    refreshLive();
    let debounceTimer = null;
    const unsub = client.subscribeStream(
      () => {
        clearTimeout(debounceTimer);
        debounceTimer = setTimeout(() => refreshLive(), 150);
      },
      (st) => setStreamStatus(st)
    );
    const fallbackPoll = setInterval(() => refreshLive(), 3000);
    return () => {
      clearTimeout(debounceTimer);
      clearInterval(fallbackPoll);
      unsub();
    };
  }, [mode, isLive, client, refreshLive]);

  // Escape closes drawer/command palette; Ctrl/Cmd+K toggles command palette
  useEffect(() => {
    const onKey = (e) => {
      if (e.key === 'Escape') {
        setDrawer(null);
        setCmdkOpen(false);
      }
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdkQuery('');
        setCmdkOpen((o) => !o);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const openConsole = (targetTenant = null) => {
    if (targetTenant) {
      setTenant(targetTenant);
      try {
        localStorage.setItem('forewarn-tenant', targetTenant);
      } catch (e) {}
    }
    window.history.replaceState(null, '', '#console');
    setMode('app');
    window.scrollTo(0, 0);
  };

  const openSite = () => {
    window.history.replaceState(null, '', '#top');
    setMode('site');
    setDrawer(null);
    window.scrollTo(0, 0);
  };

  // Pick an onboarded account ('' = all). Accounts are live data, so leave a demo tenant if one is open.
  const switchAccount = (id) => {
    const next = (accounts || []).find((a) => a.id === id);
    chooseAccount(next ? next.id : '');
    if (!isLive) {
      setTenant('live');
      setDrawer(null);
      try {
        localStorage.setItem('forewarn-tenant', 'live');
      } catch (e) {}
    }
    toast(next ? `Showing ${next.display_name}` : 'Showing all accounts');
  };

  // Keep inviteCode in sync if hash changes
  useEffect(() => {
    const syncInvite = () => setInviteCode(inviteCodeFromHash());
    window.addEventListener('hashchange', syncInvite);
    return () => window.removeEventListener('hashchange', syncInvite);
  }, []);

  const openTour = () => {
    window.history.replaceState(null, '', '#welcome');
    setMode('tour');
    setDrawer(null);
    window.scrollTo(0, 0);
  };

  const openAuth = (targetHash = '#login', keepNotice = false) => {
    window.history.replaceState(null, '', targetHash);
    setInviteCode(inviteCodeFromHash());
    if (!keepNotice) setAuthNotice('');
    setMode('auth');
    setDrawer(null);
    refreshAuth();
    window.scrollTo(0, 0);
  };

  const handleRegistered = (user) => {
    setAuthState({ checked: true, setup_required: false, enforced: true, authenticated: false, user: null });
    setAuthPrefillEmail((user && user.email) || '');
    setAuthNotice('Account created. Please sign in to continue.');
    setInviteCode('');
    toast('Account created — please sign in');
    window.history.replaceState(null, '', '#login');
    setMode('auth');
    window.scrollTo(0, 0);
  };

  const handleAuthenticated = (user) => {
    setAuthState({ checked: true, setup_required: false, enforced: true, authenticated: true, user });
    setAuthNotice('');
    setAuthPrefillEmail('');
    setInviteCode('');
    toast(`Signed in as ${user.name}`);
    openConsole('live');
  };

  const handleLogout = async () => {
    try {
      await client.authLogout();
    } catch (e) {}
    setAuthState((prev) => ({ ...prev, authenticated: false, user: null }));
    setLiveData(null);
    setTeamOpen(false);
    toast('Signed out');
    if (authState.enforced) openAuth('#login');
  };

  const switchTenant = (id) => {
    if (id === tenant) return;
    setTenant(id);
    try {
      localStorage.setItem('forewarn-tenant', id);
    } catch (e) {}
    setDrawer(null);
    if (id === 'live') {
      toast('Connected to live backend');
    } else {
      setDemoState(createInitialDemoState(id));
      setSimRunning(true);
      const name = (TENANTS.find((t) => t[0] === id) || ['', id])[1];
      toast(`Connected to ${name}`);
    }
  };

  const runDemoScenario = useCallback(
    (scenarioId) => {
      const ids = scenarioId === 'all' ? PREVENTION_SCENARIOS.map((s) => s.id) : [scenarioId];
      const activeTenant = tenant === 't2' ? 't2' : 't1';
      const isRetail = activeTenant === 't2';
      const paused = demoPaused;

      setDemoState((prev) => {
        const next = cloneDemo(prev);
        next.scenariosRun = { ...(next.scenariosRun || {}) };
        const pushLog = (level, comp, event, msg, f = '') => {
          next.logs.unshift({ n: next.logs.length + 1, ts: next.now, level, comp, event, msg, f });
        };
        const upsertFinding = (id, obj) => {
          const idx = next.findings.findIndex((x) => x.id === id);
          if (idx >= 0) next.findings[idx] = { id, ...obj };
          else next.findings.unshift({ id, ...obj });
        };

        ids.forEach((sid) => {
          next.scenariosRun[sid] = true;
          if (sid === 'preemptive_cut') {
            const target = isRetail ? 'cardholder-vault-sql' : 'portal-db';
            const edgeSrc = isRetail ? 'promo-2024.asteria.example' : 'legacy-promo.meridian.example';
            upsertFinding('F-2001', {
              state: paused ? 'predictive' : 'resolved',
              title: `Attack path from ${edgeSrc} to ${target} neutralized`,
              kind: 'Preemptive defense · Attack path cut',
              asset: target,
              sources: 'Knowledge Graph, Exposure Sentinel, Attack Path Agent',
              evidence: `Graph linked exposed staging ingress -> role privilege -> ${target}.`,
              action: paused ? 'Waiting for approval (autonomy paused).' : 'Public route blocked & verified by Verification Agent before any exploit.',
              agents: ['Attack Path Agent', 'Vulnerability and Exposure Agent', 'Remediation Agent', 'Verification Agent'],
            });
            next.audit.unshift({ what: `Cut public reachability path to ${target}`, how: paused ? 'Queued HITL approval' : 'Pre-approved by Policy', result: paused ? 'Pending' : 'Verified', f: 'F-2001' });
            next.agentStatus['Attack Path Agent'] = { text: `Severed 2-hop attack chain to ${target}`, t: next.now };
            next.agentStatus['Remediation Agent'] = { text: `Blocked exposed ingress route to ${target}`, t: next.now };
            next.feed.unshift({ t: next.now, phase: 'Predict', who: 'Attack Path Agent', text: `Identified choke point on ${target} and triggered preemptive cut.` });
            pushLog('NOTICE', 'Attack Path Agent', 'graph.attack_path', `Preemptively severed path ${edgeSrc} -> ${target}`, 'F-2001');
          } else if (sid === 'shadow_ai') {
            const aiNode = isRetail ? 'marketing-unapproved-gpt' : 'shadow-llm-proxy-02';
            upsertFinding('F-2002', {
              state: paused ? 'anomaly' : 'resolved',
              title: `Shadow AI endpoint ${aiNode} quarantined & API keys revoked`,
              kind: 'AI Asset Defense · Shadow AI',
              asset: aiNode,
              sources: 'Passive Traffic Tap, Knowledge Graph, Policy Engine',
              evidence: `Unmanaged LLM endpoint accessed customer PII/IP data with local shared API key.`,
              action: paused ? 'Awaiting CMDB & egress block approval.' : 'Disabled local key auth, quarantined egress, and registered in CMDB.',
              agents: ['Asset and Telemetry Agent', 'Policy engine', 'Remediation Agent', 'Knowledge and Learning Agent'],
            });
            next.audit.unshift({ what: `Quarantined Shadow AI endpoint ${aiNode}`, how: paused ? 'Pending HITL' : 'Pre-approved by Policy', result: paused ? 'Waiting' : 'Verified', f: 'F-2002' });
            next.agentStatus['Asset and Telemetry Agent'] = { text: `Classified Shadow AI ${aiNode} and fed Knowledge Graph`, t: next.now };
            next.agentStatus['Knowledge and Learning Agent'] = { text: `Stored Shadow AI guardrail for ${aiNode}`, t: next.now };
            next.feed.unshift({ t: next.now, phase: 'Prevent', who: 'Asset and Telemetry Agent', text: `Discovered & classified Shadow AI ${aiNode}; policy quarantined shared-key egress.` });
            pushLog('WARN', 'Asset and Telemetry Agent', 'discovery.shadow_ai', `Shadow AI ${aiNode} classified & contained`, 'F-2002');
          } else if (sid === 'zeroday_vpatch') {
            const host = isRetail ? 'checkout-api-01' : 'portal-web-01';
            const route = isRetail ? 'POST /checkout/apply-coupon' : 'POST /export/render';
            upsertFinding('F-1042', {
              state: paused ? 'suspected' : 'resolved',
              title: `Zero-day shell behavior on ${host} (${route}) contained via Virtual Patch`,
              kind: 'Zero-day behavioral · Virtual patch',
              asset: host,
              sources: 'Falco, Knowledge Graph, Zero-Day Mitigation Agent',
              evidence: `Process child spawned unexpected shell from ${route}; no CVE matched.`,
              action: paused ? 'Containment paused for approval.' : 'ZeroDayMitigationAgent deployed WAF virtual patch & saved Sigma detection.',
              agents: ['Identity and Behaviour Agent', 'SOC Orchestrator', 'Risk and Correlation Agent', 'Remediation Agent', 'Knowledge and Learning Agent'],
            });
            next.contained = !paused;
            next.intel.unshift({ name: `Zero-day ${route} behavior`, text: `No CVE matched; virtual patch active across Knowledge Graph siblings.`, status: 'Protected', ok: true });
            next.audit.unshift({ what: `Deployed Zero-Day WAF virtual patch on ${host} (${route})`, how: paused ? 'Paused' : 'ZeroDay Sub-Agent + Policy', result: paused ? 'Waiting' : 'Verified', f: 'F-1042' });
            next.agentStatus['SOC Orchestrator'] = { text: `Spawned ZeroDayMitigationAgent for ${host}`, t: next.now };
            next.agentStatus['Risk and Correlation Agent'] = { text: `Fused parallel signals -> Zero-day virtual patch on ${host}`, t: next.now };
            next.feed.unshift({ t: next.now, phase: 'Respond', who: 'SOC Orchestrator', text: `Spawned ZeroDayMitigationAgent; virtual patch blocked ${route} without waiting for a CVE.` });
            pushLog('ALERT', 'ZeroDayMitigationAgent', 'zeroday.virtual_patch', `Applied reversible virtual patch on ${host}`, 'F-1042');
          } else if (sid === 'identity_decoy') {
            const decoy = next.decoys[0] ? next.decoys[0].name : 'Decoy credential';
            const role = isRetail ? 'pos-settlement-sp' : 'portal-app-role';
            if (next.decoys[0]) {
              next.decoys[0] = { ...next.decoys[0], status: 'Tripped & Blocked', ok: false, text: `Accessed unexpectedly; active session on ${role} immediately revoked.` };
            }
            if (next.moving[0]) {
              next.moving[0] = { ...next.moving[0], status: 'Rotated now', ok: true };
            }
            upsertFinding('F-2003', {
              state: paused ? 'suspected' : 'resolved',
              title: `Canary ${decoy} touched — ${role} session revoked & rotated`,
              kind: 'Deception + Moving Target',
              asset: role,
              sources: 'Deception Agent, Threat Intel, Moving Target Rotation',
              evidence: `Touched canary trap linked in Knowledge Graph to ${role}.`,
              action: paused ? 'Waiting for human approval.' : 'Revoked active tokens and rotated credentials via Moving Target Defense.',
              agents: ['Deception sensor', 'Threat Intelligence Agent', 'Risk and Correlation Agent', 'Remediation Agent'],
            });
            next.audit.unshift({ what: `Revoked ${role} session & rotated creds on decoy trip`, how: 'Policy confidence 1.0', result: 'Verified', f: 'F-2003' });
            next.agentStatus['Deception sensor'] = { text: `Canary ${decoy} triggered instant containment`, t: next.now };
            next.feed.unshift({ t: next.now, phase: 'Detect', who: 'Deception sensor', text: `Canary ${decoy} caught intrusion; session revoked & rotated automatically.` });
            pushLog('ALERT', 'Deception Agent', 'deception.decoy_touched', `Canary ${decoy} trapped attacker -> ${role} rotated`, 'F-2003');
          } else if (sid === 'supply_chain') {
            const ci = isRetail ? 'vendor-ci-runner' : 'ci-deploy service account';
            const repo = isRetail ? 'asteria-storefront (SBOM)' : 'customer-portal (SBOM)';
            if (next.baselines[0]) {
              next.baselines[0] = { ...next.baselines[0], status: 'Hardened', ok: true, text: `${ci} token scoped back to authorized pipelines after anomaly.` };
            }
            upsertFinding('F-2004', {
              state: paused ? 'anomaly' : 'resolved',
              title: `CI/CD token drift & KEV dependency mitigated in ${repo}`,
              kind: 'Supply chain · SBOM + IAM',
              asset: repo,
              sources: 'GitHub Audit, KEV Catalogue, Identity Behaviour Agent',
              evidence: `${ci} attempted unauthorized repo read alongside CISA KEV library alert.`,
              action: paused ? 'Pending approval.' : 'Restored branch protection, rotated CI secret, and staged KEV upgrade PR.',
              agents: ['Vulnerability and Exposure Agent', 'Identity and Behaviour Agent', 'Policy engine', 'Remediation Agent'],
            });
            next.audit.unshift({ what: `Locked branch protection & rotated ${ci} token`, how: 'Bounded Autonomy', result: 'Verified', f: 'F-2004' });
            next.agentStatus['Identity and Behaviour Agent'] = { text: `Stopped unauthorized repo drift by ${ci}`, t: next.now };
            next.agentStatus['Vulnerability and Exposure Agent'] = { text: `Matched CISA KEV dependency in ${repo} -> fix staged`, t: next.now };
            next.feed.unshift({ t: next.now, phase: 'Harden', who: 'Identity and Behaviour Agent', text: `Blocked ${ci} lateral repo access and hardened ${repo} branch policy.` });
            pushLog('NOTICE', 'Policy engine', 'supply_chain.prevented', `Mitigated CI/CD & SBOM drift in ${repo}`, 'F-2004');
          }
        });

        next.hist[Math.max(1, next.step)] = next.findings.filter((f) => f.state !== 'resolved').length;
        return next;
      });

      const label = scenarioId === 'all' ? 'All 5 prevention scenarios executed by agents' : `Scenario "${scenarioId}" prevented by agents`;
      toast(label);
    },
    [tenant, demoPaused, toast],
  );

  const handleDemoDecide = (id, approved) => {
    const a = demoState.approvals.find((x) => x.id === id);
    if (!a) return;
    setDemoState((prev) => {
      const next = cloneDemo(prev);
      next.approvals = next.approvals.filter((x) => x.id !== id);
      next.decided[id] = approved ? 'approved' : 'declined';
      next.audit.unshift({ what: a.title, how: approved ? 'Approved by you' : 'Declined by you', result: approved ? 'Verification running' : 'Not applied', f: a.finding });
      next.logs.unshift({
        n: next.logs.length + 1,
        ts: next.now,
        level: approved ? 'INFO' : 'WARN',
        comp: 'Analyst',
        event: approved ? 'approval.approved' : 'approval.declined',
        msg: `${id} ${approved ? 'approved' : 'declined'} by the analyst: ${a.title}`,
        f: a.finding,
      });
      return next;
    });
    toast(approved ? 'Approved' : 'Declined');

    if (!approved) return;
    setTimeout(() => {
      setDemoState((prev) => {
        const next = cloneDemo(prev);
        const entry = next.audit.find((x) => x.what === a.title && x.result === 'Verification running');
        if (entry) entry.result = 'Verified';
        next.logs.unshift({
          n: next.logs.length + 1,
          ts: next.now,
          level: 'INFO',
          comp: 'Verification Agent',
          event: 'verification.passed',
          msg: `Verified: ${a.title}`,
          f: a.finding,
        });
        if (a.contain) {
          next.contained = true;
          next.audit = next.audit.filter((x) => x !== entry);
          ['Blocked the unfamiliar outbound address', 'Isolated portal-web-01', 'Revoked the application role session', 'Added a WAF rule as a virtual patch']
            .reverse()
            .forEach((w) => next.audit.unshift({ what: w, how: 'Approved by you', result: 'Verified', f: 'F-1042' }));
          const f1042 = next.findings.find((f) => f.id === 'F-1042');
          if (f1042) f1042.action = 'Containment applied after approval. Waiting for an analyst to confirm the incident.';
        }
        const group = Object.keys(APPROVALS).filter((k) => APPROVALS[k].finding === a.finding && next.requested[k]);
        const openF = next.findings.find((f) => f.id === a.finding);
        const ready = group.every((k) => next.decided[k] === 'approved') && (a.finding !== 'F-1042' || next.decided['A-4'] === 'approved');
        if (ready && openF && openF.state !== 'resolved') {
          openF.state = 'resolved';
          openF.action = 'Closed with verification evidence.';
          next.feed.unshift({
            t: next.feed[0] ? next.feed[0].t : 'Now',
            phase: 'Verify',
            who: 'Verification Agent',
            text: `Confirmed the fix for ${a.finding} and closed it.`,
          });
          next.agentStatus['Verification Agent'] = {
            text: `Confirmed the fix for ${a.finding} and closed it.`,
            t: next.feed[0].t,
          };
        }
        return next;
      });
    }, 1800);
  };

  const handleDecideApproval = async (id, approved) => {
    if (!isLive) return handleDemoDecide(id, approved);
    try {
      await client.decideApproval(id, approved);
      toast(approved ? 'Approved' : 'Declined');
      refreshLive();
    } catch (e) {
      toast(e.message);
    }
  };

  const handleCloseCase = async (id, verdict) => {
    try {
      await client.closeCase(id, verdict);
      toast(`Case ${id} closed as ${verdict.replace('_', ' ')}`);
      refreshLive();
    } catch (e) {
      toast(e.message);
    }
  };

  const handleToggleAutonomy = async () => {
    if (!isLive) {
      const nextPaused = !demoPaused;
      setDemoPaused(nextPaused);
      setDemoState((prev) => {
        const next = cloneDemo(prev);
        next.logs.unshift({
          n: next.logs.length + 1,
          ts: next.now,
          level: 'WARN',
          comp: 'Analyst',
          event: nextPaused ? 'policy.autonomy_paused' : 'policy.autonomy_resumed',
          msg: nextPaused ? 'Autonomous actions paused by the analyst' : 'Autonomous actions resumed by the analyst',
          f: '',
        });
        return next;
      });
      toast(nextPaused ? 'Autonomous actions paused' : 'Autonomous actions resumed');
      return;
    }
    const nextOn = !(liveData && liveData.health && liveData.health.autonomy);
    try {
      await client.setAutonomy(nextOn);
      toast(nextOn ? 'Autonomous actions resumed' : 'Autonomous actions paused');
      refreshLive();
    } catch (e) {
      toast(e.message);
    }
  };

  const handleSyncConnectors = async () => {
    setSyncing(true);
    try {
      const res = await client.pollConnectors();
      toast(`Cloud poll complete: ${res.polled} alert(s), ${res.exposures} new exposure(s)`);
      refreshLive();
    } catch (e) {
      toast(e.message);
    } finally {
      setSyncing(false);
    }
  };

  const handleIngestLogs = async (rawPayload) => {
    try {
      let body = rawPayload;
      if (typeof rawPayload === 'string') {
        try {
          body = JSON.parse(rawPayload);
        } catch (e) {
          body = rawPayload;
        }
      }
      const res = await client.ingestRawLogs(body);
      toast(`Ingested ${res.normalized_count} event(s) (${(res.formats || []).join(', ')})`);
      setTimeout(() => refreshLive(), 350);
      return res;
    } catch (e) {
      toast(e.message);
      throw e;
    }
  };

  const flowModel = useMemo(
    () => buildFlowModel({ isLive, liveData, demoState, demoPaused }),
    [isLive, liveData, demoState, demoPaused]
  );

  // Render AuthScreen for #login, #setup, #invite=..., or when live backend enforces auth and user is signed out
  const needsLiveAuth = mode === 'app' && isLive && authState.enforced && !authState.authenticated && !apiToken;
  if (mode === 'auth' || needsLiveAuth) {
    const h = window.location.hash;
    const screenMode = inviteCode
      ? 'invite'
      : h === '#setup' || (authState.setup_required && h !== '#login')
      ? 'setup'
      : 'login';
    return html`
      <div>
        <${AuthScreen}
          mode=${screenMode}
          inviteCode=${inviteCode}
          initialEmail=${authPrefillEmail}
          notice=${authNotice}
          setupRequired=${authState.setup_required}
          client=${client}
          theme=${theme}
          onToggleTheme=${() => setTheme((t) => (t === 'light' ? 'dark' : 'light'))}
          onAuthenticated=${handleAuthenticated}
          onRegistered=${handleRegistered}
          onSwitchMode=${(hash) => openAuth(hash)}
          onBack=${openSite}
          onSkipDemo=${() => openConsole('t1')}
        />
        <${Toast} message=${toastMsg} />
      </div>
    `;
  }

  if (mode === 'tour') {
    return html`
      <div>
        <${WelcomeTour}
          theme=${tourTheme}
          onToggleTheme=${() => setTourTheme((t) => (t === 'light' ? 'dark' : 'light'))}
          onOpenApp=${() => openConsole()}
          onOpenLive=${() => openConsole('live')}
          onOpenSite=${openSite}
        />
        <${Toast} message=${toastMsg} />
      </div>
    `;
  }

  if (mode === 'site') {
    return html`
      <div>
        <${LandingSite}
          theme=${theme}
          onToggleTheme=${() => setTheme((t) => (t === 'light' ? 'dark' : 'light'))}
          onOpenApp=${() => openConsole()}
          onOpenLive=${() => openConsole('live')}
          onOpenTour=${openTour}
          onOpenLogin=${() => openAuth('#login')}
          onOpenRegister=${() => openAuth('#setup')}
          setupRequired=${authState.setup_required}
          authUser=${authState.user}
        />
        <${Toast} message=${toastMsg} />
      </div>
    `;
  }

  const fnInfo = FN[VIEW_FN[view] || 'monitor'];
  const [title, sub] = VIEW_TITLES[view] || VIEW_TITLES.overview;
  const pendingCount = isLive
    ? liveData
      ? liveData.approvals.filter((a) => a.status === 'pending').length
      : 0
    : demoState.approvals.length;

  const srcRows = !isLive
    ? [
        ['AWS connected', true],
        ['Azure connected', true],
        ['GitHub connected', true],
      ]
    : [[liveOk ? 'Backend connected' : 'Backend unreachable', liveOk]].concat(
        liveData && liveData.health
          ? liveData.health.connectors.map((c) => [`${c.name} ${c.connected ? 'connected' : 'not connected'}`, c.connected])
          : []
      );

  // Knowledge-graph node -> Findings tab, with that finding opened as a detail card
  const openLiveFinding = (findingId) => {
    setFindingFocus(findingId);
    setDrawer(null);
    setView('findings');
    window.scrollTo(0, 0);
  };

  const openCaseAndGo = (caseId) => {
    setLiveCaseSel(caseId);
    setDrawer(null);
    setView('investigation');
    window.scrollTo(0, 0);
    refreshLive(caseId);
  };

  const renderView = () => {
    switch (view) {
      case 'overview':
        return html`<${OverviewView}
          isLive=${isLive}
          liveData=${liveData}
          demoState=${demoState}
          onGoView=${(v) => { setView(v); window.scrollTo(0, 0); }}
          onOpenFinding=${(id) => setDrawer({ type: 'finding', id })}
          onOpenCase=${openCaseAndGo}
        />`;
      case 'live':
        return html`<${LiveOpsView} isLive=${isLive} liveData=${liveData} demoState=${demoState} />`;
      case 'prealert':
        return html`<${PrealertView}
          isLive=${isLive}
          liveData=${liveData}
          demoState=${demoState}
          demoPaused=${demoPaused}
          tenant=${tenant}
          flowModel=${flowModel}
          selectedAgent=${drawer && drawer.type === 'agent' ? drawer.id : null}
          onSelectAgent=${(id) => setDrawer({ type: 'agent', id })}
          onToggleAutonomy=${handleToggleAutonomy}
          onRunScenario=${isLive ? async (scenarioId) => {
            try {
              const r = await client.runPreventiveScenario(scenarioId);
              toast(`Preventive SOC scenario started: ${r.scenario || scenarioId}`);
              refreshLive();
            } catch (e) {
              toast(e.message);
            }
          } : runDemoScenario}
          onRunProactive=${isLive ? async () => {
            try {
              const r = await client.runProactiveCycle();
              toast(`Proactive LangGraph cycle complete (${(r.results || []).length} agents)`);
              refreshLive();
            } catch (e) {
              toast(e.message);
            }
          } : null}
          onGoView=${(v) => { setView(v); window.scrollTo(0, 0); }}
        />`;
      case 'findings':
        return html`<${FindingsView}
          isLive=${isLive}
          liveData=${liveData}
          demoState=${demoState}
          onOpenFinding=${(id) => setDrawer({ type: 'finding', id })}
          focusId=${findingFocus}
          onFocusFinding=${setFindingFocus}
        />`;
      case 'incidents':
        return html`<${IncidentsView}
          isLive=${isLive}
          liveData=${liveData}
          tenant=${tenant}
          onOpenCase=${openCaseAndGo}
          onOpenIncident=${(item) => setDrawer({ type: 'incident', item })}
          onToast=${toast}
        />`;
      case 'investigation':
        return html`<${InvestigationView}
          isLive=${isLive}
          liveData=${liveData}
          liveCaseSel=${liveCaseSel}
          onSelectCase=${openCaseAndGo}
          onDecideApproval=${handleDecideApproval}
          onCloseCase=${handleCloseCase}
          demoState=${demoState}
        />`;
      case 'discovery':
        return html`<${AssetDiscoveryView}
          isLive=${isLive}
          liveData=${liveData}
          tenant=${tenant}
          scenariosRun=${demoState.scenariosRun || {}}
          onRunScenario=${!isLive ? runDemoScenario : null}
          onRunDiscoveryScan=${isLive ? async () => {
            try {
              const snap = await client.runDiscoveryScan(true);
              toast(`Discovery scan complete: ${snap.total_assets} assets across ${account ? 'all accounts' : '8 domains'}`);
              refreshLive();
            } catch (e) {
              toast(e.message);
            }
          } : null}
          onRebuildKg=${isLive ? async () => {
            try {
              const kg = await client.rebuildKnowledgeGraph();
              toast(`Knowledge Graph rebuilt (${kg.node_count} nodes, ${kg.chain_count} chains)`);
              refreshLive();
            } catch (e) {
              toast(e.message);
            }
          } : null}
          onDecideApproval=${handleDecideApproval}
          onToast=${toast}
          onOpenKgFinding=${isLive ? openLiveFinding : null}
        />`;
      case 'paths':
        return html`<${AttackPathsView}
          isLive=${isLive}
          liveData=${liveData}
          demoState=${demoState}
          onOpenFinding=${(id) => setDrawer({ type: 'finding', id })}
          onOpenKgFinding=${isLive ? openLiveFinding : null}
          onRebuildKg=${isLive ? async () => {
            try {
              const kg = await client.rebuildKnowledgeGraph();
              toast(`Live Azure Knowledge Graph rebuilt (${kg.node_count} nodes, ${kg.chain_count} chains)`);
              refreshLive();
            } catch (e) {
              toast(e.message);
            }
          } : null}
          onTriggerLiveAttack=${isLive ? async () => {
            try {
              const r = await client.ingestRawLogs({
                source: 'Azure WAF / Entra Sign-In',
                rule: 'az.waf.prompt_injection_and_token_probe',
                severity: 'high',
                category: 'identity',
                title: 'Non-privileged user probing vulnerable AI endpoint ai-endpoint-demo',
                description: 'Unusual sign-in from external IP 185.220.101.44 using non-privileged account std-contractor-dev attempting shared API key brute-force and bulk read on ai-endpoint-demo and storage-account-demo.',
                entities: {
                  user: 'std-contractor-dev@example.onmicrosoft.com',
                  ip: '185.220.101.44',
                  resource: 'ai-endpoint-demo',
                  country: 'RO',
                },
              });
              toast(`Live attack ingested (${(r.accepted || []).length} alert) — LangGraph triage & policy block triggered`);
              setTimeout(() => client.rebuildKnowledgeGraph().then(() => refreshLive()).catch(() => {}), 1400);
              refreshLive();
            } catch (e) {
              toast(e.message);
            }
          } : null}
          onGoView=${(v) => { setView(v); window.scrollTo(0, 0); }}
        />`;
      case 'patching':
        return html`<${PatchingView}
          isLive=${isLive}
          liveData=${liveData}
          demoState=${demoState}
          onDecideApproval=${handleDecideApproval}
        />`;
      case 'network':
        return html`<${NetworkView} tenant=${tenant} isLive=${isLive} client=${client} onToast=${toast} />`;
      case 'behaviour':
        return html`<${BehaviourView} client=${client} />`;
      case 'identitypaths':
        return html`<${IdentityPathsView} client=${client} />`;
      case 'agents':
        return html`<${AgentsView}
          isLive=${isLive}
          liveData=${liveData}
          demoState=${demoState}
          onOpenCase=${openCaseAndGo}
          onRunScenario=${isLive ? async (scenarioId) => {
            try {
              const r = await client.runPreventiveScenario(scenarioId);
              toast(`Preventive SOC scenario started: ${r.scenario || scenarioId}`);
              refreshLive();
            } catch (e) {
              toast(e.message);
            }
          } : runDemoScenario}
          onRunProactive=${isLive ? async () => {
            try {
              const r = await client.runProactiveCycle();
              toast(`Proactive LangGraph cycle complete (${(r.results || []).length} agents)`);
              refreshLive();
            } catch (e) {
              toast(e.message);
            }
          } : null}
        />`;
      case 'approvals':
        return html`<${ApprovalsView}
          isLive=${isLive}
          liveData=${liveData}
          demoState=${demoState}
          onDecideApproval=${handleDecideApproval}
          onUndoAction=${async (id, target) => {
            try {
              await client.undoAction(id);
              toast(`${target} can sign in again`);
            } catch (e) {
              toast(e.message);
            }
            refreshLive();
          }}
          onOpenCase=${openCaseAndGo}
        />`;
      case 'logs':
        return html`<${LogsView}
          isLive=${isLive}
          liveData=${liveData}
          demoState=${demoState}
          initialQuery=${logSearchPrefill}
          onClearInitialQuery=${() => setLogSearchPrefill('')}
          onOpenFinding=${(id) => setDrawer({ type: 'finding', id })}
          onOpenCase=${openCaseAndGo}
          onToast=${toast}
        />`;
      case 'onboarding':
        return html`<${OnboardingView}
          isLive=${isLive}
          liveData=${liveData}
          liveUrl=${apiUrl}
          onSyncConnectors=${handleSyncConnectors}
          onIngestLogs=${handleIngestLogs}
          onAddDecoy=${async (name) => { await client.addDecoy(name); toast(`Registered decoy ${name}`); refreshLive(); }}
          onAddInventory=${async (item) => { await client.addInventory(item); toast(`Added ${item.asset} to inventory`); refreshLive(); }}
          onAddChangeWindow=${async (w) => { await client.addChangeWindow(w); toast(`Change window added for ${w.target}`); refreshLive(); }}
          tenant=${tenant}
          onToast=${toast}
        />`;
      default:
        return null;
    }
  };

  return html`
    <div id="app" className=${`app${navCollapsed ? ' side-collapsed' : ''}`} style=${{ '--fx': fnInfo[1] }}>
      <aside className="side">
        <div className="side-head">
          <a className="brand" href="#top" onClick=${(e) => { e.preventDefault(); openSite(); }} aria-label="Back to the Forewarn site">
            <${BrandMark} />
            <span className="brand-name">Forewarn</span>
          </a>
          <button
            type="button"
            className="side-toggle"
            aria-controls="nav"
            aria-expanded=${!navCollapsed}
            aria-label=${navCollapsed ? 'Expand navigation' : 'Collapse navigation'}
            title=${navCollapsed ? 'Expand navigation' : 'Collapse navigation'}
            onClick=${() => setNavCollapsed((c) => !c)}
          >
            <${Icon} name=${navCollapsed ? 'sideExpand' : 'sideCollapse'} />
          </button>
        </div>
        <${AccountSwitcher}
          accounts=${accounts}
          current=${account}
          isLive=${isLive}
          failed=${accountsFailed}
          tenantLabel=${(TENANTS.find((t) => t[0] === tenant) || ['', ''])[1]}
          onSelect=${switchAccount}
          onOpen=${refreshAccounts}
        />
        <nav id="nav" aria-label="Console">
          ${NAV.map((item) =>
            item.group
              ? html`<div key=${item.group} className="group">${item.group}</div>`
              : html`
                  <button
                    key=${item.id}
                    className="nav"
                    style=${{ '--fx': FN[VIEW_FN[item.id]][1] }}
                    aria-current=${view === item.id ? 'page' : undefined}
                    title=${navCollapsed ? item.label : undefined}
                    onClick=${() => {
                      setDrawer(null);
                      setView(item.id);
                      window.scrollTo(0, 0);
                    }}
                  >
                    <${Icon} name=${item.id} />
                    <span>${item.label}</span>
                    ${item.badge && pendingCount ? html`<span className="count num">${pendingCount}</span>` : null}
                  </button>
                `
          )}
        </nav>
        <div className="foot">
          <div id="srcList">
            ${srcRows.map(
              ([lbl, ok]) => html`
                <div key=${lbl} className=${`src ${ok ? '' : 'off'}`}>${lbl}</div>
              `
            )}
          </div>
          ${authState.user
            ? html`
                <div className="auth-user">
                  <div>
                    <b title=${authState.user.email}>${authState.user.name}</b>
                    <small>${authState.user.role}</small>
                  </div>
                  <div className="auth-user-actions">
                    ${authState.user.role === 'owner'
                      ? html`<button type="button" onClick=${() => setTeamOpen(true)}>Team</button>`
                      : null}
                    <button type="button" onClick=${handleLogout}>Sign out</button>
                  </div>
                </div>
              `
            : html`<a href="#setup" onClick=${(e) => { e.preventDefault(); openAuth(authState.setup_required ? '#setup' : '#login'); }}>${authState.setup_required ? 'Set up owner login' : 'Sign in'}</a>`}
          <a href="#welcome" onClick=${(e) => { e.preventDefault(); openTour(); }}>New here? Take the welcome tour</a>
          <a href="#top" onClick=${(e) => { e.preventDefault(); openSite(); }}>Back to overview site</a>
          <a href="https://github.com/SATYASAI-UPPALA/Forewarn" target="_blank" rel="noreferrer">Source code (AGPL-3.0)</a>
        </div>
      </aside>

      <div className="shell">
        <header className="top">
          <div>
            <h1>
              ${title}
              <span className="fn-chip">${fnInfo[0]}</span>
            </h1>
            <p>${sub}</p>
          </div>
          <div className="right">
            <button
              className="cmdk-btn"
              onClick=${() => { setCmdkQuery(''); setCmdkOpen(true); }}
              title="Quick jump & actions (Ctrl+K)"
            >
              <${Icon} name="investigation" />
              <span>Quick jump</span>
              <kbd>Ctrl K</kbd>
            </button>
            <button
              className="theme-btn"
              onClick=${() => setTheme((t) => (t === 'light' ? 'dark' : 'light'))}
              aria-label=${`Switch to ${theme === 'light' ? 'dark' : 'light'} mode`}
            >
              <${Icon} name=${theme === 'light' ? 'moon' : 'sun'} />
              ${theme === 'light' ? 'Dark mode' : 'Light mode'}
            </button>

            <div className="tenant" role="group" aria-label="Connected tenant">
              <label htmlFor="tenantSel">Tenant</label>
              <select id="tenantSel" value=${tenant} onChange=${(e) => switchTenant(e.target.value)}>
                ${TENANTS.map(([id, label]) => html`<option key=${id} value=${id}>${label}</option>`)}
              </select>
            </div>

            ${isLive
              ? html`<button className="theme-btn" onClick=${() => setDrawer({ type: 'settings' })} title="Live backend URL & token">
                  <${Icon} name="settings" />
                </button>`
              : null}
            <span className="tag">${isLive ? 'Live data' : 'Simulated run'}</span>
            <span className="avatar" title="Analyst on duty">AN</span>
          </div>
        </header>

        <div className="content">
          ${!isLive
            ? html`
                <div className="simbar">
                  <span className="pill tone-blue">${demoState.now}</span>
                  <span id="simStatus">
                    ${demoState.step >= SCRIPT.length
                      ? `Scenario complete (${SCRIPT.length}/${SCRIPT.length} events)`
                      : demoState.feed[0]
                      ? `${demoState.feed[0].who}: ${demoState.feed[0].text}`
                      : 'Ready to play 3-day security operations scenario'}
                  </span>
                  <button
                    className="btn btn-ghost btn-sm"
                    onClick=${() => setSimRunning((r) => !r)}
                    disabled=${demoState.step >= SCRIPT.length}
                  >
                    <${Icon} name=${simRunning ? 'pause' : 'play'} />
                    ${simRunning ? 'Pause' : 'Play'}
                  </button>
                  <button
                    className="btn btn-ghost btn-sm"
                    onClick=${() => {
                      setDemoState(createInitialDemoState(tenant === 't2' ? 't2' : 't1'));
                      setSimRunning(true);
                      toast('Simulation restarted');
                    }}
                  >
                    <${Icon} name="refresh" />
                    Restart
                  </button>
                  <div className="simprog">
                    <i style=${{ width: `${(demoState.step / SCRIPT.length) * 100}%` }}></i>
                  </div>
                </div>
              `
            : html`<${LiveBanner}
                live=${{ url: apiUrl, ok: liveOk, err: liveErr, data: liveData, streamStatus, syncing }}
                onSync=${handleSyncConnectors}
                onOpenSettings=${() => setDrawer({ type: 'settings' })}
                onOpenIngest=${() => setDrawer({ type: 'ingest' })}
              />`}

          ${isLive && account ? html`<${AccountNotice} account=${account} health=${liveData && liveData.health} onShowAll=${() => switchAccount('')} />` : null}

          <main id="view">${renderView()}</main>
        </div>
      </div>

      <${InspectorDrawer}
        drawer=${drawer}
        onClose=${() => setDrawer(null)}
        isLive=${isLive}
        liveData=${liveData}
        demoState=${demoState}
        flowModel=${flowModel}
        onGoView=${(v) => { setView(v); window.scrollTo(0, 0); }}
        onAgentLogs=${(comp) => { setLogSearchPrefill(comp); setView('logs'); window.scrollTo(0, 0); }}
        connectionUrl=${apiUrl}
        connectionToken=${apiToken}
        onSaveConnection=${(u, t) => {
          saveConnectionSettings(u, t);
          setApiUrl(u.replace(/\/+$/, ''));
          setApiToken(t);
          toast('Backend settings saved');
        }}
        onIngestLogs=${handleIngestLogs}
      />

      <${Toast} message=${toastMsg} />

      ${cmdkOpen
        ? (() => {
            const items = [
              ...NAV.filter((x) => !x.group).map((x) => ({
                label: `Go to ${x.label}`,
                hint: (VIEW_TITLES[x.id] || ['', ''])[1],
                ic: x.id,
                run: () => { setView(x.id); window.scrollTo(0, 0); },
              })),
              ...(accounts || []).map((a) => ({
                label: `Switch account: ${a.display_name}`,
                hint: `${a.org_name} · ${a.environment}`,
                ic: 'cloud',
                run: () => switchAccount(a.id),
              })),
              ...((accounts || []).length
                ? [{ label: 'Switch account: All accounts', hint: 'Every connected account together', ic: 'layers', run: () => switchAccount('') }]
                : []),
              {
                label: 'Onboard another account',
                hint: 'Connect a new Azure subscription',
                ic: 'plus',
                run: () => window.location.assign(onboardingHref()),
              },
              ...TENANTS.map(([tid, tlbl]) => ({
                label: `Switch tenant: ${tlbl}`,
                hint: 'Change active workspace',
                ic: 'onboarding',
                run: () => switchTenant(tid),
              })),
              {
                label: `Switch to ${theme === 'light' ? 'Dark' : 'Light'} mode`,
                hint: 'Toggle color theme',
                ic: theme === 'light' ? 'moon' : 'sun',
                run: () => setTheme((t) => (t === 'light' ? 'dark' : 'light')),
              },
              ...(isLive
                ? [{
                    label: 'Ingest raw cloud logs',
                    hint: 'Open CloudTrail / GuardDuty / Azure / Falco normalizer',
                    ic: 'terminal',
                    run: () => setDrawer({ type: 'ingest' }),
                  }]
                : []),
            ].filter((it) => !cmdkQuery.trim() || (it.label + ' ' + it.hint).toLowerCase().includes(cmdkQuery.trim().toLowerCase()));

            return html`
              <div className="cmdk-overlay" onClick=${() => setCmdkOpen(false)}>
                <div className="cmdk-box" onClick=${(e) => e.stopPropagation()} role="dialog" aria-label="Command palette">
                  <input
                    className="cmdk-input"
                    autoFocus
                    placeholder="Jump to view, switch tenant, or run action..."
                    value=${cmdkQuery}
                    onInput=${(e) => setCmdkQuery(e.target.value)}
                  />
                  <ul className="cmdk-list">
                    ${items.map(
                      (it, idx) => html`
                        <li key=${idx}>
                          <button
                            className="cmdk-item"
                            onClick=${() => {
                              it.run();
                              setCmdkOpen(false);
                            }}
                          >
                            <span><${Icon} name=${it.ic} /> ${it.label}</span>
                            <small>${it.hint}</small>
                          </button>
                        </li>
                      `
                    )}
                  </ul>
                </div>
              </div>
            `;
          })()
        : null}

      ${teamOpen && authState.user && authState.user.role === 'owner'
        ? html`<${TeamModal} client=${client} currentUser=${authState.user} onClose=${() => setTeamOpen(false)} onToast=${toast} />`
        : null}
    </div>
  `;
}
