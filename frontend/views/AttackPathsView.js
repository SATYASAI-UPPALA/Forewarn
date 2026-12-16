import { html, useState } from '../lib/html.js';
import { AG_COLS, AG_NODES } from '../data/demoData.js';
import { lt } from '../lib/format.js';
import { EmptyState, KpiCard, Panel, SeverityPill } from '../components/Common.js';

export function AttackPathsView({ isLive, liveData, demoState, onOpenFinding, onGoView }) {
  const [pathSel, setPathSel] = useState(null);

  if (isLive) {
    if (!liveData) return html`<${Panel}><${EmptyState} text="Waiting for backend telemetry..." /></${Panel}>`;
    const paths = liveData.findings.filter((f) => f.kind === 'attack-path');
    const crit = (liveData.config && liveData.config.critical_assets) || [];
    const openItems = [
      ...liveData.findings.filter((f) => f.status === 'open' && f.kind !== 'attack-path').map((f) => ({ id: f.id, title: f.title, entities: f.entities || {} })),
      ...liveData.cases.filter((c) => c.status !== 'closed').map((c) => ({ id: c.id, title: c.title, entities: c.entities || {} })),
    ];
    const ag = liveData.agents.long_lived.find((a) => a.name === 'Attack Path Agent');

    // Build dynamic SVG topology from live items -> shared entities -> critical assets
    const nodes = [];
    const edges = [];
    openItems.slice(0, 4).forEach((it, idx) => {
      nodes.push({ id: it.id, col: 0, row: idx, title: it.id, sub: it.title.slice(0, 22) });
      const vals = Object.values(it.entities || {}).filter(Boolean);
      vals.slice(0, 2).forEach((v, vi) => {
        const entId = `ent:${v}`;
        if (!nodes.some((n) => n.id === entId)) {
          nodes.push({ id: entId, col: 1, row: nodes.filter((n) => n.col === 1).length, title: String(v).slice(0, 22), sub: 'Shared entity' });
        }
        edges.push({ from: it.id, to: entId, live: true });
        if (crit.includes(v)) {
          const cid = `crit:${v}`;
          if (!nodes.some((n) => n.id === cid)) {
            nodes.push({ id: cid, col: 2, row: nodes.filter((n) => n.col === 2).length, title: String(v), sub: 'Critical asset', crown: true });
          }
          edges.push({ from: entId, to: cid, live: true });
        }
      });
    });

    crit.forEach((c) => {
      const cid = `crit:${c}`;
      if (!nodes.some((n) => n.id === cid)) {
        nodes.push({ id: cid, col: 2, row: nodes.filter((n) => n.col === 2).length, title: c, sub: 'Critical asset', crown: true });
      }
    });

    const pos = (n) => [24 + n.col * 340, 48 + n.row * 74];
    const h = Math.max(240, 60 + Math.max(nodes.filter((n) => n.col === 0).length, nodes.filter((n) => n.col === 1).length, nodes.filter((n) => n.col === 2).length, 1) * 76);

    return html`
      <div>
        <div className="kpis" style=${{ marginBottom: '16px' }}>
          <${KpiCard} label="Attack paths discovered" value=${paths.length} tone=${paths.length ? 'tone-orange' : ''} foot="Multi-hop chains to critical assets" />
          <${KpiCard} label="Open exposures & cases" value=${openItems.length} foot="Nodes modelled by Attack Path Agent" />
          <${KpiCard} label="Critical assets configured" value=${crit.length} foot=${crit.length ? crit.join(', ') : 'Set critical_assets in backend/config.json'} />
        </div>

        <${Panel} title="Live attack graph" sub=${ag ? ag.error || ag.last_action : ''}>
          ${nodes.length
            ? html`
                <div className="ag-wrap">
                  <svg className="ag" viewBox=${`0 0 920 ${h}`} role="img" aria-label="Live attack graph">
                    <text className="col" x="24" y="24">Open weakness or case</text>
                    <text className="col" x="364" y="24">Shared identity / host / resource</text>
                    <text className="col" x="704" y="24">Critical asset</text>
                    ${edges.map((e, idx) => {
                      const a = nodes.find((n) => n.id === e.from);
                      const b = nodes.find((n) => n.id === e.to);
                      if (!a || !b) return null;
                      const [x1, y1] = pos(a);
                      const [x2, y2] = pos(b);
                      return html`<path key=${idx} className="ag-e live" style=${{ '--c': 'var(--s-suspected)' }} d=${`M${x1 + 190} ${y1 + 26}C${x1 + 250} ${y1 + 26},${x2 - 60} ${y2 + 26},${x2} ${y2 + 26}`} />`;
                    })}
                    ${nodes.map((n) => {
                      const [x, y] = pos(n);
                      return html`
                        <g key=${n.id} className=${`ag-n ${n.crown ? 'crown hot' : 'hot'}`} style=${{ '--c': n.crown ? 'var(--s-confirmed)' : 'var(--blue)' }}>
                          <rect x=${x} y=${y} width="190" height="52" rx="10" />
                          <text className="t" x=${x + 12} y=${y + 22}>${n.title}</text>
                          <text className="s" x=${x + 12} y=${y + 39}>${n.sub}</text>
                        </g>
                      `;
                    })}
                  </svg>
                </div>
              `
            : html`<${EmptyState} text="No open weaknesses or critical assets to graph yet. Configure critical_assets in backend/config.json or ingest alerts." />`}
        </${Panel}>

        <div className="g">
          <${Panel} className="c12" title="Attack-path findings">
            ${paths.length
              ? html`
                  <div className="logwrap">
                    <table className="logs inc">
                      <thead><tr><th>ID</th><th>Raised</th><th>Severity</th><th>Path</th><th>Details</th></tr></thead>
                      <tbody>
                        ${paths.map(
                          (f) => html`
                            <tr key=${f.id}>
                              <td className="num">${f.id}</td>
                              <td className="num">${lt(f.ts)}</td>
                              <td><${SeverityPill} severity=${f.severity} /></td>
                              <td>${f.title}</td>
                              <td><small>${f.detail}</small></td>
                            </tr>
                          `
                        )}
                      </tbody>
                    </table>
                  </div>
                `
              : html`<${EmptyState} text="No multi-hop attack path discovered yet. When 2+ open findings or cases share an entity leading to a critical asset, the Attack Path Agent records it here." />`}
          </${Panel}>
        </div>
      </div>
    `;
  }

  // Demo mode
  const S = demoState;
  const apv = (id) => (S.decided[id] === 'approved' ? ['Done', 'ok', 1] : S.decided[id] === 'declined' ? ['Declined', 'warn', 0] : S.requested[id] ? ['Waiting for approval', 'warn', 0] : ['Being planned', 'warn', 0]);
  const apCont = () => (S.contained ? ['Done', 'ok', 1] : S.requested['A-5'] ? apv('A-5') : ['Policy is deciding', 'warn', 0]);

  const AP = [
    {
      id: 'AP-1', f: 'F-1039', risk: 86, name: 'Leaked credential to the customer database', kind: 'Predicted. Nobody has used this path.',
      hops: [
        ['leak', 'dev', 'Sign in with the leaked password', 'T1078', 'Reset the credential', () => (S.audit.some((a) => a.what.startsWith('Reset the leaked')) ? ['Done', 'ok', 1] : ['Being planned', 'warn', 0])],
        ['dev', 'admin', 'Switch to the unused administrator role', 'T1078.004', 'Remove the role', () => apv('A-2')],
        ['admin', 'db', 'Connect to the database from the internet', 'T1213', 'Restrict the database to the application subnet', () => apv('A-3')],
      ],
    },
    {
      id: 'AP-2', f: 'F-1031', risk: 78, name: 'Exploited CVE to the customer database', kind: 'Predicted. The CVE is being exploited elsewhere.',
      hops: [
        ['net', 'web2', 'Exploit the published CVE on the web server', 'T1190', 'Patch the web server', () => apv('A-1')],
        ['web2', 'approle', 'Read the role credentials from instance metadata', 'T1552.005', 'Rotate the credentials on a short schedule', () => [S.moving[0].status, 'ok', 0]],
        ['approle', 'db', 'Query customer records as the application', 'T1213', 'Decoy record raises an alert on bulk reads', () => [S.decoys[2].status === 'Untouched' ? 'Watching' : 'Touched', 'ok', 0]],
      ],
    },
    {
      id: 'AP-3', f: 'F-1042', risk: 97, name: 'Unknown flaw to the storage buckets', kind: 'In use. An intruder is on this path.',
      hops: [
        ['net', 'web1', 'Exploit an unknown flaw in a portal component', 'T1190', 'Virtual patch at the WAF', apCont],
        ['web1', 'approle', 'Start a shell and use the workload role', 'T1059.004', 'Isolate the workload and revoke the session', apCont],
        ['approle', 's3', 'List and read storage buckets', 'T1530', 'Rebuild from a clean image', () => apv('A-4')],
      ],
    },
  ];

  const apState = (p) => {
    const f = S.findings.find((x) => x.id === p.f);
    if (!f) return null;
    const hops = p.hops.map((h) => h[5]());
    const state = f.state === 'resolved' ? 'closed' : hops.some((h) => h[2]) ? 'broken' : 'open';
    return {
      state, hops, f,
      c: `var(--s-${state === 'open' ? f.state : 'resolved'})`,
      ec: `var(--s-${f.state})`,
      risk: state === 'open' ? p.risk : state === 'broken' ? Math.round(p.risk * 0.2) : 0,
      label: state === 'open' ? (p.id === 'AP-3' ? 'In use' : 'Open') : state === 'broken' ? 'Broken' : 'Closed',
      tone: state === 'open' ? (p.id === 'AP-3' ? 'tone-red' : 'tone-orange') : 'tone-green',
    };
  };

  const live = AP.map((p) => ({ p, s: apState(p) })).filter((x) => x.s).sort((a, b) => b.s.risk - a.s.risk);
  const open = live.filter((x) => x.s.state === 'open');
  const sel = live.find((x) => x.p.id === pathSel) || live[0] || null;
  const reach = new Set(open.map((x) => x.p.hops[x.p.hops.length - 1][1])).size;
  const top = open.length ? Math.max(...open.map((x) => x.s.risk)) : 0;
  const cnt = {};
  open.forEach((x) => x.p.hops.forEach((h) => (cnt[h[1]] = (cnt[h[1]] || 0) + 1)));
  const choke = Object.keys(cnt).sort((a, b) => cnt[b] - cnt[a])[0];

  const NW = 176;
  const NH = 54;
  const pos = (k) => {
    const n = AG_NODES[k];
    return [14 + n[0] * 258, 44 + n[1] * 96];
  };
  const inSel = sel ? new Set(sel.p.hops.flatMap((h) => [h[0], h[1]])) : null;
  const hot = {};
  [...live].filter((x) => x.s.state === 'open').sort((a, b) => a.p.risk - b.p.risk).forEach((x) => x.p.hops.forEach((h) => { hot[h[0]] = hot[h[1]] = x.s.ec; }));

  return html`
    <div>
      <div className="kpis" style=${{ marginBottom: '16px' }}>
        <${KpiCard}
          label="Open paths"
          value=${open.length}
          tone=${open.length ? 'tone-orange' : ''}
          foot=${`${live.filter((x) => x.s.state === 'broken').length} broken, ${live.filter((x) => x.s.state === 'closed').length} closed`}
        />
        <${KpiCard}
          label="Critical assets reachable"
          value=${reach}
          unit="of 2"
          foot=${reach ? 'Through at least one open path' : 'No open path reaches one'}
        />
        <${KpiCard}
          label="Highest path risk"
          value=${top}
          unit="of 100"
          tone=${top > 90 ? 'tone-red' : ''}
          foot="Exposure, exploitability and asset value"
        />
        <${KpiCard}
          label="Choke point"
          value=${choke && cnt[choke] > 1 ? AG_NODES[choke][2] : 'None'}
          foot=${choke && cnt[choke] > 1 ? `On ${cnt[choke]} open paths. Fixing it breaks them all.` : 'No node is shared by open paths'}
        />
      </div>

      <${Panel} title="Attack graph" sub=${live.length ? 'Choose a path below to trace it' : 'The estate as the Attack Path Agent models it'}>
        <div className="ag-wrap">
          <svg className="ag" viewBox="0 0 980 310" role="img" aria-label=${`Attack graph with ${live.length} discovered paths`}>
            ${AG_COLS.map((c, i) => html`<text key=${c} className="col" x=${14 + i * 258} y="24">${c}</text>`)}
            ${AP.map((p) => {
              const x = live.find((l) => l.p === p);
              const s = x && x.s;
              return p.hops.map((h, k) => {
                const a = pos(h[0]);
                const b = pos(h[1]);
                const x1 = a[0] + NW;
                const y1 = a[1] + NH / 2;
                const x2 = b[0];
                const y2 = b[1] + NH / 2;
                const cls = !s ? '' : s.hops[k][2] || s.state === 'closed' ? ' cut' : s.state === 'open' ? ' live' : ' held';
                const extra = (sel && sel.p === p ? ' sel' : '') + (sel && sel.p !== p ? ' dim' : '');
                const mx = (x1 + x2) / 2;
                const my = (y1 + y2) / 2;
                return html`
                  <g key=${`${p.id}-${k}`}>
                    <path className=${`ag-e${cls}${extra}`} style=${s ? { '--c': s.ec } : {}} d=${`M${x1} ${y1}C${x1 + 44} ${y1},${x2 - 44} ${y2},${x2} ${y2}`} />
                    ${s && s.hops[k][2]
                      ? html`
                          <g className=${`ag-x${sel && sel.p !== p ? ' dim' : ''}`}>
                            <title>${h[4]}: done</title>
                            <circle cx=${mx} cy=${my} r="9" />
                            <path d=${`M${mx - 3.5} ${my - 3.5}l7 7M${mx + 3.5} ${my - 3.5}l-7 7`} />
                          </g>
                        `
                      : null}
                  </g>
                `;
              });
            })}
            ${Object.keys(AG_NODES).map((k) => {
              const n = AG_NODES[k];
              const q = pos(k);
              return html`
                <g
                  key=${k}
                  className=${`ag-n${hot[k] ? ' hot' : ''}${n[0] === 3 ? ' crown' : ''}${inSel && !inSel.has(k) ? ' dim' : ''}`}
                  style=${hot[k] ? { '--c': hot[k] } : {}}
                >
                  <rect x=${q[0]} y=${q[1]} width=${NW} height=${NH} rx="10" />
                  <text className="t" x=${q[0] + 14} y=${q[1] + 23}>${n[2]}</text>
                  <text className="s" x=${q[0] + 14} y=${q[1] + 41}>${n[3]}</text>
                </g>
              `;
            })}
          </svg>
        </div>
        <div className="legend ag-legend">
          <span className="l-open">Open step</span>
          <span className="l-held">Step on a broken path</span>
          <span className="l-cut">Step removed by a fix</span>
          <span className="l-none">Possible link, not part of a path</span>
        </div>
      </${Panel}>

      <div className="g">
        <${Panel} className="c4" title="Paths" sub=${live.length ? 'Highest risk first' : ''}>
          ${live.length
            ? html`
                <div className="apcards">
                  ${live.map(
                    ({ p, s }) => html`
                      <button
                        key=${p.id}
                        className="apcard"
                        style=${{ '--c': s.c }}
                        aria-pressed=${sel && sel.p === p}
                        onClick=${() => setPathSel(p.id)}
                      >
                        <div className="top">
                          <span className="num">${p.id} · ${p.f}</span>
                          <span className=${`pill ${s.tone}`}>${s.label}</span>
                        </div>
                        <b>${p.name}</b>
                        <div className="risk">
                          <i style=${{ '--w': `${s.risk}%` }}></i>
                          <span className="num">${s.risk}</span>
                        </div>
                      </button>
                    `
                  )}
                </div>
              `
            : html`<${EmptyState} text="No path found yet. Paths appear as weaknesses are discovered." />`}
        </${Panel}>

        <${Panel}
          className="c8"
          title=${sel ? sel.p.name : 'Path detail'}
          sub=${sel ? sel.p.kind : ''}
          end=${sel ? html`<span className=${`pill ${sel.s.tone}`}>${sel.s.label}</span>` : null}
        >
          ${sel
            ? html`
                <div>
                  <table>
                    <thead><tr><th>Step</th><th>How it works</th><th>Fix that breaks it</th><th>Fix status</th></tr></thead>
                    <tbody>
                      ${sel.p.hops.map((h, k) => {
                        const st = sel.s.hops[k];
                        return html`
                          <tr key=${k}>
                            <td><b>${AG_NODES[h[0]][2]} → ${AG_NODES[h[1]][2]}</b></td>
                            <td>${h[2]}<small className="num">${h[3]}</small></td>
                            <td>${h[4]}</td>
                            <td><span className=${st[1]}>${st[0]}</span></td>
                          </tr>
                        `;
                      })}
                    </tbody>
                  </table>
                  <div className="ob-foot" style=${{ justifyContent: 'flex-start' }}>
                    <button className="btn btn-sm" onClick=${() => onOpenFinding(sel.p.f)}>Open finding ${sel.p.f}</button>
                    ${S.approvals.some((a) => a.finding === sel.p.f)
                      ? html`<button className="btn btn-ghost btn-sm" onClick=${() => onGoView('approvals')}>Review approvals</button>`
                      : null}
                  </div>
                </div>
              `
            : html`<${EmptyState} text="Choose a path to see each step and the fix that removes it." />`}
        </${Panel}>
      </div>
    </div>
  `;
}
