import { html, useState } from '../lib/html.js';
import { AG_COLS, AG_NODES } from '../data/demoData.js';
import { lt } from '../lib/format.js';
import { EmptyState, KpiCard, Panel, SeverityPill } from '../components/Common.js';
import { KnowledgeGraphViz } from '../components/KnowledgeGraphViz.js';
import { LiveAzureAttackCanvas } from '../components/LiveAzureAttackCanvas.js';

export function AttackPathsView({ isLive, liveData, demoState, onOpenFinding, onOpenKgFinding, onRebuildKg, onTriggerLiveAttack, onGoView }) {
  const [pathSel, setPathSel] = useState(null);
  const [kgMode, setKgMode] = useState('canvas');

  if (isLive) {
    if (!liveData) return html`<${Panel}><${EmptyState} text="Waiting for backend telemetry..." /></${Panel}>`;
    const paths = liveData.findings.filter((f) => f.kind === 'attack-path');
    const kg = liveData.knowledgeGraph || {
      schema_version: 'hybrid-azure-kg-v2',
      node_count: 0,
      edge_count: 0,
      crown_jewel_count: 0,
      technique_count: 0,
      chain_count: 0,
      choke_point_count: 0,
      nodes: [],
      edges: [],
      chains: [],
      choke_points: [],
      agent_feeds: [],
      crown_jewel_names: [],
    };
    const crit = [...new Set([
      ...((liveData.config && liveData.config.critical_assets) || []),
      ...((kg && kg.crown_jewel_names) || []),
    ])];
    const ag = liveData.agents.long_lived.find((a) => a.name === 'Attack Path Agent');

    return html`
      <div>
        <div className="kpis" style=${{ marginBottom: '16px' }}>
          <${KpiCard} label="Live KG nodes · edges" value=${`${kg.node_count || 0} · ${kg.edge_count || 0}`} tone="tone-blue" foot="Built live from Azure Resource Manager, RBAC & Defender" />
          <${KpiCard} label="Attack chains to crown jewels" value=${kg.chain_count || 0} tone=${kg.chain_count ? 'tone-orange' : 'tone-green'} foot=${`${crit.length} crown-jewel targets tracked`} />
          <${KpiCard} label="MITRE patterns · Choke points" value=${`${kg.technique_count || 0} · ${kg.choke_point_count || 0}`} tone="tone-violet" foot="Shared pivots breaking multiple chains at once" />
          <${KpiCard} label="Attack-path findings" value=${paths.length} tone=${paths.length ? 'tone-orange' : ''} foot=${ag ? ag.last_action || 'Continuously evaluated' : 'Attack Path Agent'} />
        </div>

        <${Panel}
          title="Live Azure Security Knowledge Graph & End-to-End Agent Flow"
          sub="Interactive Azure force-graph + synchronized agent flowchart showing Discovery -> Patterns -> Vulnerabilities -> Non-Privileged Attack -> Policy Block"
          end=${html`
            <div className="filters" role="group" aria-label="Knowledge graph mode">
              <button aria-pressed=${kgMode === 'canvas'} onClick=${() => setKgMode('canvas')}>Force Graph + Agent Flow</button>
              <button aria-pressed=${kgMode === 'matrix'} onClick=${() => setKgMode('matrix')}>4-Column Graph Matrix</button>
            </div>
          `}
        >
          ${(kg.nodes || []).length
            ? kgMode === 'canvas'
              ? html`<${LiveAzureAttackCanvas} kg=${kg} liveData=${liveData} onTriggerLiveAttack=${onTriggerLiveAttack} onRebuildKg=${onRebuildKg} onOpenFinding=${onOpenKgFinding} />`
              : html`<${KnowledgeGraphViz} kg=${kg} isLive=${true} onRebuildKg=${onRebuildKg} onOpenFinding=${onOpenKgFinding} />`
            : html`<${EmptyState} text="No live Knowledge Graph nodes yet. Click Sync cloud or Rebuild Knowledge Graph to pull Azure assets." />`}
        </${Panel}>

        <div className="g">
          <${Panel} className="c7" title="Live Azure multi-hop attack chains" sub=${`${(kg.chains || []).length} computed paths to crown jewels`}>
            ${(kg.chains || []).length
              ? html`
                  <div className="logwrap">
                    <table className="logs inc">
                      <thead><tr><th>ID</th><th>Hops</th><th>Chain Summary</th><th>Target</th><th>Relations</th></tr></thead>
                      <tbody>
                        ${(kg.chains || []).map(
                          (c) => html`
                            <tr key=${c.id}>
                              <td className="num">${c.id}</td>
                              <td className="num">${c.hops}</td>
                              <td>${c.summary}</td>
                              <td><span className="pill tone-pink">${c.target_label}</span></td>
                              <td><small>${(c.rels || []).join(', ')}</small></td>
                            </tr>
                          `
                        )}
                      </tbody>
                    </table>
                  </div>
                `
              : html`<${EmptyState} text="No live attack chains computed yet." />`}
          </${Panel}>

          <${Panel} className="c5" title="Top choke points & agent feeds" sub="Breaking one choke point severs multiple attack paths">
            ${(kg.choke_points || []).length
              ? html`
                  <ul className="rowlist" style=${{ marginBottom: '12px' }}>
                    ${(kg.choke_points || []).slice(0, 6).map(
                      (cp) => html`
                        <li key=${cp.id || cp.label}>
                          <span>${cp.label}<small>${cp.domain || cp.node_type || 'Choke point'}</small></span>
                          <span className="warn">${cp.chains_cut} chain(s)</span>
                        </li>
                      `
                    )}
                  </ul>
                `
              : null}
            ${(kg.agent_feeds || []).length
              ? html`
                  <ul className="rowlist">
                    ${(kg.agent_feeds || []).map(
                      (af) => html`
                        <li key=${af.agent}>
                          <span>${af.agent}<small>${af.reads}</small></span>
                          <span className="ok">Fed</span>
                        </li>
                      `
                    )}
                  </ul>
                `
              : html`<${EmptyState} text="Agent feeds populate after Knowledge Graph build." />`}
          </${Panel}>
        </div>

        <div className="g">
          <${Panel}
            className="c6"
            title="Privileged Identity Patterns"
            sub=${`${((kg.identity_summary || {}).privileged_count) || 0} privileged Azure principals & RBAC escalation patterns`}
            end=${html`<span className="pill tone-red">High Blast Radius</span>`}
          >
            ${((kg.privileged_patterns && kg.privileged_patterns.rules) || []).length
              ? html`
                  <div className="filters" style=${{ marginBottom: '12px' }}>
                    ${kg.privileged_patterns.rules.map(
                      (r) => html`<span key=${r.name} className="pill tone-orange">${r.name} · ${r.count}</span>`
                    )}
                  </div>
                `
              : null}
            ${((kg.privileged_patterns && kg.privileged_patterns.identities) || []).length
              ? html`
                  <div className="logwrap">
                    <table className="logs">
                      <thead><tr><th>Principal</th><th>Azure RBAC / Entra Roles</th><th>Matched Pattern</th><th>Risk</th></tr></thead>
                      <tbody>
                        ${kg.privileged_patterns.identities.slice(0, 12).map(
                          (id) => html`
                            <tr key=${id.id}>
                              <td><b>${id.name}</b><small>${id.kind}</small></td>
                              <td><small>${(id.roles || []).join(', ')} (${(id.scopes || []).join(', ')})</small></td>
                              <td><small>${(id.matched_patterns || []).join(' · ')}</small></td>
                              <td className="num"><span className="pill tone-red">${id.risk_score}</span></td>
                            </tr>
                          `
                        )}
                      </tbody>
                    </table>
                  </div>
                `
              : html`<${EmptyState} text="No privileged identities mapped yet. Click Rebuild Knowledge Graph to pull Azure RBAC." />`}
          </${Panel}>

          <${Panel}
            className="c6"
            title="Non-Privileged Identity Patterns"
            sub=${`${((kg.identity_summary || {}).non_privileged_count) || 0} standard/read-only principals · ${(kg.identity_summary || {}).entra_graph_connected ? 'Entra Graph User.Read.All ON' : 'Azure RBAC active (grant Graph User.Read.All to include unassigned bulk users)'}`}
            end=${html`<span className="pill tone-green">Baseline & Drift Watch</span>`}
          >
            ${((kg.non_privileged_patterns && kg.non_privileged_patterns.rules) || []).length
              ? html`
                  <div className="filters" style=${{ marginBottom: '12px' }}>
                    ${kg.non_privileged_patterns.rules.map(
                      (r) => html`<span key=${r.name} className="pill tone-teal">${r.name} · ${r.count}</span>`
                    )}
                  </div>
                `
              : null}
            ${((kg.non_privileged_patterns && kg.non_privileged_patterns.identities) || []).length
              ? html`
                  <div className="logwrap">
                    <table className="logs">
                      <thead><tr><th>Principal</th><th>Assigned Roles</th><th>Pattern Classification</th><th>Risk</th></tr></thead>
                      <tbody>
                        ${kg.non_privileged_patterns.identities.slice(0, 12).map(
                          (id) => html`
                            <tr key=${id.id}>
                              <td><b>${id.name}</b><small>${id.kind}</small></td>
                              <td><small>${(id.roles || []).join(', ')} (${(id.scopes || []).join(', ')})</small></td>
                              <td><small>${(id.matched_patterns || []).join(' · ')}</small></td>
                              <td className="num"><span className="pill tone-blue">${id.risk_score}</span></td>
                            </tr>
                          `
                        )}
                      </tbody>
                    </table>
                  </div>
                `
              : html`<${EmptyState} text="No non-privileged identities mapped yet. Assign Reader role to bulk users or grant Graph User.Read.All." />`}
          </${Panel}>
        </div>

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
