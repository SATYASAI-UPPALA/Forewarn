import { html, useMemo, useState } from '../lib/html.js';
import { Icon } from '../lib/icons.js';
import { DEMO_DISCOVERY_BY_TENANT, DEMO_DISCOVERY, PREVENTION_SCENARIOS } from '../data/demoData.js';
import { EmptyState, GaugeViz, KpiCard, Panel } from '../components/Common.js';
import { KnowledgeGraphViz } from '../components/KnowledgeGraphViz.js';

const DOMAIN_META = {
  it_infra: ['agents', 'blue'],
  cloud_saas: ['cloud', 'teal'],
  easm: ['discovery', 'orange'],
  identities: ['lock', 'violet'],
  ot_iot: ['live', 'amber'],
  ai_assets: ['sparkles', 'pink'],
  data_assets: ['logs', 'red'],
  code_supply: ['patching', 'green'],
};

const METHOD_LABEL = {
  agent_based: 'Agent-based',
  agentless: 'Agentless',
  passive: 'Passive traffic',
  outside_in: 'Outside-in',
  correlation: 'Correlation',
};

// Group a domain's assets by what they are, so a long list reads as a few named groups.
function groupAssets(assets) {
  const groups = new Map();
  for (const a of assets) {
    const title = a.category || a.kind || 'Other';
    if (!groups.has(title)) groups.set(title, { title, desc: a.category_desc || '', items: [] });
    groups.get(title).items.push(a);
  }
  return [...groups.values()].sort((x, y) => y.items.length - x.items.length || x.title.localeCompare(y.title));
}

function UnifiedAssetGraph({ assets, edges, selectedId, onSelect }) {
  const nodes = (assets || []).slice(0, 15);
  if (!nodes.length) {
    return html`<${EmptyState} text="No assets matched the selected filter." />`;
  }

  // Place nodes into 3 semantic columns so relationships read left -> right cleanly
  const colOf = (a) => {
    if (a.domain === 'easm' || a.domain === 'code_supply' || a.domain === 'ot_iot') return 0;
    if (a.domain === 'ai_assets' || a.domain === 'data_assets') return 2;
    return 1;
  };
  const cols = [[], [], []];
  nodes.forEach((n) => cols[colOf(n)].push(n));

  const W = 900;
  const maxRows = Math.max(1, ...cols.map((c) => c.length));
  const H = Math.max(240, maxRows * 58 + 54);
  const xs = [150, 450, 750];

  const pos = new Map();
  cols.forEach((col, ci) => {
    const gap = col.length ? (H - 46) / col.length : H;
    col.forEach((n, ri) => {
      pos.set(n.id, { x: xs[ci], y: 36 + ri * gap + gap / 2 - 14, node: n });
    });
  });

  const visEdges = (edges || []).filter((e) => pos.has(e.from) && pos.has(e.to));

  return html`
    <div className="ag-wrap">
      <svg className="ag" viewBox=${`0 0 ${W} ${H}`} role="img" aria-label="Unified AI Asset Relationship Graph">
        <text className="col" x="150" y="18" textAnchor="middle">External · Code · OT</text>
        <text className="col" x="450" y="18" textAnchor="middle">Cloud · Compute · Identities</text>
        <text className="col" x="750" y="18" textAnchor="middle">AI Models · Data Stores</text>

        ${visEdges.map((e, i) => {
          const p1 = pos.get(e.from);
          const p2 = pos.get(e.to);
          const x1 = p1.x + (p1.x < p2.x ? 96 : p1.x > p2.x ? -96 : 0);
          const y1 = p1.y;
          const x2 = p2.x + (p1.x < p2.x ? -96 : p1.x > p2.x ? 96 : 0);
          const y2 = p2.y;
          const mx = (x1 + x2) / 2;
          const d = `M${x1} ${y1} C${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`;
          const isLit = selectedId && (e.from === selectedId || e.to === selectedId);
          return html`
            <g key=${`${e.from}-${e.to}-${i}`}>
              <path
                className=${`ag-e ${isLit ? 'live sel' : 'held'}`}
                style=${{ '--c': isLit ? 'var(--blue)' : 'var(--s-predictive)' }}
                d=${d}
              />
              <text x=${mx} y=${(y1 + y2) / 2 - 4} textAnchor="middle" fontSize="10" fill="var(--dim)">
                ${e.rel}
              </text>
            </g>
          `;
        })}

        ${nodes.map((n) => {
          const p = pos.get(n.id);
          const hot = n.shadow || n.risk_score >= 80;
          const tone = n.shadow ? 'var(--s-suspected)' : n.domain === 'ai_assets' ? 'var(--pink)' : n.domain === 'easm' ? 'var(--s-anomaly)' : 'var(--blue)';
          const isSel = selectedId === n.id;
          return html`
            <g
              key=${n.id}
              className=${`ag-n ${hot ? 'hot' : ''} ${isSel ? 'crown' : ''}`}
              style=${{ '--c': tone, cursor: 'pointer' }}
              onClick=${() => onSelect(isSel ? null : n.id)}
            >
              <rect x=${p.x - 96} y=${p.y - 21} width="192" height="42" rx="9" />
              <text className="t" x=${p.x - 84} y=${p.y - 3}>${n.name.slice(0, 22)}</text>
              <text className="s" x=${p.x - 84} y=${p.y + 13}>
                ${n.shadow ? 'Shadow / unowned' : n.criticality} · ${n.sensitivity}
              </text>
            </g>
          `;
        })}
      </svg>
    </div>
  `;
}

export function AssetDiscoveryView({
  isLive,
  liveData,
  tenant = 't1',
  scenariosRun = {},
  onRunScenario,
  onRunDiscoveryScan,
  onRebuildKg,
  onDecideApproval,
  onToast,
  onOpenKgFinding,
}) {
  const [domainFilter, setDomainFilter] = useState('all');
  const [methodFilter, setMethodFilter] = useState('all');
  const [flagFilter, setFlagFilter] = useState('all');
  const [query, setQuery] = useState('');
  const [selectedAssetId, setSelectedAssetId] = useState(null);
  const [hoveredDomain, setHoveredDomain] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [demoApproved, setDemoApproved] = useState({});

  const data = useMemo(() => {
    if (!isLive) return DEMO_DISCOVERY_BY_TENANT[tenant] || DEMO_DISCOVERY;
    if (liveData && liveData.discovery) return liveData.discovery;
    return null;
  }, [isLive, liveData, tenant]);

  if (isLive && !data) {
    return html`
      <${Panel} title="AI Asset Discovery" sub="Initializing continuous multi-domain discovery...">
        <${EmptyState} text="Waiting for backend discovery snapshot..." />
      </${Panel}>
    `;
  }

  const filteredAssets = (data.assets || []).filter((a) => {
    if (domainFilter !== 'all' && a.domain !== domainFilter) return false;
    if (methodFilter !== 'all' && a.method !== methodFilter) return false;
    if (flagFilter === 'shadow' && !a.shadow && !a.orphan) return false;
    if (flagFilter === 'drift' && a.cmdb_synced) return false;
    if (query.trim()) {
      const q = query.trim().toLowerCase();
      const hay = `${a.name} ${a.kind} ${a.owner} ${a.source} ${a.exposure} ${a.sensitivity}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const selectedAsset = (data.assets || []).find((a) => a.id === selectedAssetId) || null;
  const pendingApprovals = isLive
    ? data.pending_cmdb_approvals || []
    : (data.pending_cmdb_approvals || []).filter((p) => !demoApproved[p.id]);

  const handleScan = async () => {
    if (!onRunDiscoveryScan) return;
    setScanning(true);
    try {
      await onRunDiscoveryScan();
    } finally {
      setScanning(false);
    }
  };

  return html`
    <div>
      <!-- Outcomes & Compliance Summary -->
      <div className="kpis" style=${{ marginBottom: '16px' }}>
        <${KpiCard}
          label="Hybrid asset visibility"
          value=${`${data.visibility_pct}%`}
          tone="tone-green"
          viz=${html`<${GaugeViz} value=${data.visibility_pct} />`}
          foot=${`${data.total_assets} unified assets across 8 domains`}
        />
        <${KpiCard}
          label="CMDB sync accuracy"
          value=${`${data.cmdb_accuracy_pct}%`}
          tone=${data.cmdb_accuracy_pct >= 90 ? 'tone-blue' : 'tone-amber'}
          viz=${html`<${GaugeViz} value=${data.cmdb_accuracy_pct} />`}
          foot=${data.unsynced_count ? `${data.unsynced_count} awaiting HITL CMDB approval` : 'All assets synchronized cleanly'}
        />
        <${KpiCard}
          label="Shadow & orphan flags"
          value=${data.shadow_count + data.orphan_count}
          tone=${data.shadow_count ? 'tone-orange' : 'tone-green'}
          foot=${`${data.shadow_count} unowned / shadow · ${data.orphan_count} orphan disks/snapshots`}
        />
        <${KpiCard}
          label="Exposure speed"
          value="Continuous"
          tone="tone-violet"
          foot="Finds new cloud, external & AI assets in hours instead of weeks"
        />
      </div>

      <!-- 8-Domain Coverage Matrix -->
      <div className="g">
        <${Panel}
          className="c12"
          title="8-Domain hybrid discovery coverage"
          sub="Click any domain to filter the unified asset graph and deduplicated inventory"
          end=${html`
            <div style=${{ display: 'flex', gap: '8px', alignItems: 'center' }}>
              ${domainFilter !== 'all'
                ? html`<button className="btn btn-ghost btn-sm" onClick=${() => setDomainFilter('all')}>All domains</button>`
                : null}
              ${!isLive && onRunScenario
                ? html`<button className="btn btn-sm" onClick=${() => onRunScenario('all')}>
                    <${Icon} name="sparkles" />
                    Prevent all 5 scenarios
                  </button>`
                : null}
              ${isLive && onRunDiscoveryScan
                ? html`<button className="btn btn-sm" onClick=${handleScan} disabled=${scanning}>
                    <${Icon} name="refresh" />
                    ${scanning ? 'Scanning cloud & CMDB...' : 'Run AI discovery scan'}
                  </button>`
                : null}
            </div>
          `}
        >
          <div className="dom-grid">
            ${(data.domains || []).map((d, idx) => {
              const [ic, tone] = DOMAIN_META[d.id] || ['discovery', 'blue'];
              const active = domainFilter === d.id;
              const isHover = hoveredDomain === d.id;
              const domAssets = (data.assets || []).filter((a) => a.domain === d.id);
              const domGroups = isHover ? groupAssets(domAssets) : [];
              const alignRight = idx % 4 >= 2;
              return html`
                <div
                  key=${d.id}
                  className="dom-wrap"
                  onMouseEnter=${() => setHoveredDomain(d.id)}
                  onMouseLeave=${() => setHoveredDomain((cur) => (cur === d.id ? null : cur))}
                >
                  <button
                    className=${`dom-card tone-${tone} ${active ? 'on' : ''}`}
                    aria-pressed=${active}
                    onFocus=${() => setHoveredDomain(d.id)}
                    onBlur=${(e) => {
                      if (!e.currentTarget.parentElement.contains(e.relatedTarget)) {
                        setHoveredDomain((cur) => (cur === d.id ? null : cur));
                      }
                    }}
                    onClick=${() => setDomainFilter(active ? 'all' : d.id)}
                  >
                    <div className="dom-top">
                      <span className="dom-ic"><${Icon} name=${ic} /></span>
                      <strong className="num">${d.count}</strong>
                    </div>
                    <b>${d.label}</b>
                    <small>${d.desc}</small>
                  </button>
                  ${isHover
                    ? html`
                        <div className=${`dom-popover ${alignRight ? 'right' : ''}`} role="region" aria-label=${`${d.label} discovered assets`}>
                          <div className="dom-pop-head">
                            <div>
                              <b className=${`tone-${tone}`}>${d.label}</b>
                              <small>${d.desc}</small>
                            </div>
                            <span className=${`pill tone-${tone}`}>${d.count} total</span>
                          </div>
                          ${domGroups.length > 1
                            ? html`
                                <div className="dom-pop-cats">
                                  ${domGroups.map(
                                    (g) => html`
                                      <span key=${g.title} className="dom-cat-chip">
                                        ${g.title} <b className="num">${g.items.length}</b>
                                      </span>
                                    `
                                  )}
                                </div>
                              `
                            : null}
                          ${domAssets.length
                            ? html`
                                <div className="dom-pop-groups">
                                  ${domGroups.map(
                                    (g) => html`
                                      <section key=${g.title} className="dom-pop-group">
                                        <h4>${g.title} <span className="num">${g.items.length}</span></h4>
                                        ${g.desc ? html`<p>${g.desc}</p>` : null}
                                        <ul className="dom-pop-list">
                                          ${g.items.map(
                                            (a) => html`
                                              <li key=${a.id}>
                                                <div className="dom-pop-name">
                                                  <b title=${a.match_key || a.name}>${a.name}</b>
                                                  <small>${a.category ? a.source || a.kind_label : `${a.kind}${a.source ? ` · ${a.source}` : ''}`}</small>
                                                </div>
                                                <span
                                                  className=${`tag ${a.criticality === 'Critical' ? 'tone-red' : a.criticality === 'High' ? 'tone-orange' : ''}`}
                                                  title="Business criticality: how much damage losing or misusing this would cause"
                                                >
                                                  ${a.criticality}
                                                </span>
                                              </li>
                                            `
                                          )}
                                        </ul>
                                      </section>
                                    `
                                  )}
                                </div>
                              `
                            : html`<div className="dom-pop-empty">No live assets discovered in ${d.label} yet.</div>`}
                          <div className="dom-pop-foot">
                            The tag on each row is its business criticality. Click the card to filter the graph and table below.
                          </div>
                        </div>
                      `
                    : null}
                </div>
              `;
            })}
          </div>
        </${Panel}>
      </div>

      <!-- Unified Asset Graph + 5 HITL Discovery Agents -->
      <div className="g">
        <${Panel}
          className="c7"
          title="Unified asset graph"
          sub="Correlated relationships linking external edge, compute, identities, AI models & data stores"
          end=${selectedAsset
            ? html`<span className="tag">${selectedAsset.name} · ${selectedAsset.owner}</span>`
            : html`<span className="tag">Click any node to inspect links</span>`}
        >
          <${UnifiedAssetGraph}
            assets=${filteredAssets}
            edges=${(data.graph && data.graph.edges) || []}
            selectedId=${selectedAssetId}
            onSelect=${setSelectedAssetId}
          />
          <div className="legend ag-legend" style=${{ marginTop: '12px' }}>
            <span className="l-dot" style=${{ '--c': 'var(--s-suspected)' }}>Shadow / High risk</span>
            <span className="l-dot" style=${{ '--c': 'var(--pink)' }}>AI Asset</span>
            <span className="l-dot" style=${{ '--c': 'var(--s-anomaly)' }}>External edge</span>
            <span className="l-dot" style=${{ '--c': 'var(--blue)' }}>Internal / Compute</span>
          </div>
        </${Panel}>

        <${Panel}
          className="c5"
          title="5-Agent discovery & governance plane"
          sub="Human-in-the-loop CMDB sync & NIST / ISO / CIS audit readiness"
        >
          <div className="disc-agents">
            ${(data.agents || []).map(
              (ag) => html`
                <div key=${ag.name} className=${`disc-ag ${ag.hitl ? 'hitl' : ''}`}>
                  <div className="disc-ag-top">
                    <b>${ag.name}</b>
                    <span className=${`pill ${ag.status === 'waiting' ? 'tone-amber' : 'tone-green'}`}>
                      ${ag.status === 'waiting' ? 'Awaiting HITL' : 'Active'}
                    </span>
                  </div>
                  <p>${ag.role}</p>
                  <small className="num">${ag.metric}</small>
                </div>
              `
            )}
          </div>

          <h3 className="dh">Audit & framework readiness</h3>
          <div className="bars">
            ${(data.compliance || []).map(
              (c) => html`
                <div className="bar" key=${c.framework} title=${c.detail} style=${{ gridTemplateColumns: '132px 1fr 38px' }}>
                  <span>${c.framework}</span>
                  <span className="track">
                    <i style=${{ color: c.score >= 90 ? 'var(--s-resolved)' : 'var(--s-anomaly)', width: `${c.score}%` }}></i>
                  </span>
                  <span className="num">${c.score}%</span>
                </div>
              `
            )}
          </div>
        </${Panel}>
      </div>

      <!-- Security Knowledge Graph Feeding Downstream Agents -->
      ${(() => {
        const prefix = tenant === 't2' ? 'a-' : 'd-';
        const chainTarget = tenant === 't2' ? 'cardholder-vault-sql' : 'cust-ledger-pg';
        const chainHost = tenant === 't2' ? 'checkout-api-01' : 'portal-web-01';
        const chainRole = tenant === 't2' ? 'pos-settlement-sp' : 'portal-app-role';
        const fndLabel = tenant === 't2' ? 'F-1042 (Coupon RCE)' : 'F-1042 (Export RCE)';
        const fndId = 'fnd:F-1042';
        const firstHostId = `${prefix}${tenant === 't2' ? 'chk' : 'portal'}`;
        const roleId = `${prefix}${tenant === 't2' ? 'sp' : 'role'}`;
        const vaultId = `${prefix}${tenant === 't2' ? 'vault' : 'cust-db'}`;
        const ranCount = Object.keys(scenariosRun || {}).length;

        const kg = (isLive && liveData && liveData.knowledgeGraph) || {
          node_count: data.total_assets + 2,
          edge_count: ((data.graph && data.graph.edges) || []).length + 2,
          crown_jewel_count: (data.assets || []).filter((a) => a.domain === 'data_assets' || a.domain === 'ai_assets' || a.criticality === 'Critical').length,
          chain_count: 4,
          nodes: [
            ...(data.assets || []).map((a) => ({
              id: a.id,
              label: a.name,
              node_type: a.domain === 'data_assets' || a.domain === 'ai_assets' || a.criticality === 'Critical' ? 'crown_jewel' : a.domain === 'identities' ? 'identity' : 'asset',
              domain: a.domain,
              kind: a.kind,
              owner: a.owner,
              exposure: a.exposure,
              risk_score: a.risk_score,
              crown_jewel: a.domain === 'data_assets' || a.domain === 'ai_assets' || a.criticality === 'Critical',
            })),
            { id: fndId, label: fndLabel, title: `Unknown exploit on ${chainHost}`, node_type: 'finding', domain: 'exploit', kind: 'Runtime finding', severity: 'high', risk_score: 94, crown_jewel: false },
          ],
          edges: [
            ...((data.graph && data.graph.edges) || []),
            { from: fndId, to: firstHostId, rel: 'exposes' },
          ],
          chains: [
            { id: 'kgp:1', path_ids: [fndId, firstHostId, roleId, vaultId], summary: `${fndLabel} -> ${chainHost} -> ${chainRole} -> ${chainTarget}` },
          ],
          choke_points: [
            { id: firstHostId, label: chainHost, domain: 'it_infra', chains_cut: 3, open_findings: 2 },
            { id: roleId, label: chainRole, domain: 'identities', chains_cut: 2, open_findings: 1 },
          ],
          agent_feeds: [
            { agent: 'Attack Path Agent', reads: `Chains to ${chainTarget} & crown jewels`, effect: ranCount ? 'Severed active attack paths preemptively' : 'Finds attack paths dynamically across clouds & identities' },
            { agent: 'Exposure Validation Agent', reads: 'Graph reachability & PCI/PII sensitivity', effect: 'Elevates findings touching AI or PII/PCI crown jewels' },
            { agent: 'Patch Planner Agent', reads: `Choke-point centrality (${chainHost})`, effect: 'Prioritizes fixes cutting the most paths' },
            { agent: 'Zero-Day Mitigation Agent', reads: '1-hop sibling & upstream/downstream neighbors', effect: 'Designs targeted WAF/NSG isolation before a CVE exists' },
          ],
        };
        return html`
          <div className="g">
            <${Panel}
              className="c12"
              title=${`Security Knowledge Graph · ${isLive ? 'Live Azure' : tenant === 't2' ? 'Asteria Retail' : 'Meridian Bank'}`}
              sub=${`${kg.node_count} nodes · ${kg.edge_count} edges · ${kg.crown_jewel_count} crown jewels · ${kg.chain_count} multi-hop attack chains`}
              end=${!isLive && onRunScenario
                ? html`<div style=${{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                    ${PREVENTION_SCENARIOS.slice(0, 3).map(
                      (sc) => html`<button
                        key=${sc.id}
                        className=${`btn btn-sm ${scenariosRun[sc.id] ? 'btn-ghost' : ''}`}
                        onClick=${() => onRunScenario(sc.id)}
                      >${scenariosRun[sc.id] ? '✓ ' : ''}${sc.badge}</button>`
                    )}
                  </div>`
                : null}
            >
              <div className="kpis" style=${{ marginBottom: '16px' }}>
                <${KpiCard} label="Knowledge Graph nodes" value=${kg.node_count} tone="tone-blue" foot="Assets + Findings + Actors + Cases" />
                <${KpiCard} label="Semantic edges" value=${kg.edge_count} tone="tone-violet" foot="exposes · guards · acts_on · impacts" />
                <${KpiCard} label="Crown jewels" value=${kg.crown_jewel_count} tone="tone-pink" foot="Data stores, AI models & critical workloads" />
                <${KpiCard} label="Graph attack chains" value=${kg.chain_count} tone=${kg.chain_count ? 'tone-orange' : 'tone-green'} foot="Fed into Attack Path & Patch agents" />
              </div>

              <${KnowledgeGraphViz} kg=${kg} isLive=${isLive} onRebuildKg=${onRebuildKg} onOpenFinding=${onOpenKgFinding} />

              ${(kg.choke_points || []).length
                ? html`
                    <div className="filters" style=${{ marginTop: '14px', marginBottom: '12px' }}>
                      <span className="note" style=${{ fontWeight: 600 }}>Top choke points:</span>
                      ${(kg.choke_points || []).slice(0, 6).map(
                        (cp) => html`<span key=${cp.id || cp.label} className="tag">${cp.label} · ${cp.chains_cut} path(s)</span>`
                      )}
                    </div>
                  `
                : null}

              <div className="logwrap">
                <table className="logs">
                  <thead><tr><th>Consuming Agent</th><th>Knowledge Graph Signal Fed</th><th>Autonomous Effect</th></tr></thead>
                  <tbody>
                    ${(kg.agent_feeds || []).map(
                      (af) => html`
                        <tr key=${af.agent}>
                          <td><b>${af.agent}</b></td>
                          <td><small>${af.reads}</small></td>
                          <td><small>${af.effect}</small></td>
                        </tr>
                      `
                    )}
                  </tbody>
                </table>
              </div>
            </${Panel}>
          </div>
        `;
      })()}

      <!-- HITL CMDB Reconciliation Gate -->
      ${pendingApprovals.length
        ? html`
            <div className="g">
              <${Panel}
                className="c12"
                title="CMDB Reconciliation Agent · Human-in-the-Loop Approvals"
                sub="Governance gate: review new or drifted assets before committing updates into the authoritative CMDB"
              >
                ${pendingApprovals.map(
                  (a) => html`
                    <div key=${a.id} className="approval">
                      <div>
                        <h3><span className="tag" style=${{ marginRight: '8px' }}>HITL Gate</span>${a.target}</h3>
                        <p>${a.reason}</p>
                      </div>
                      <div className="acts">
                        <button
                          className="btn btn-sm"
                          onClick=${() => {
                            if (isLive && onDecideApproval) {
                              onDecideApproval(a.id, true);
                            } else {
                              setDemoApproved((prev) => ({ ...prev, [a.id]: true }));
                              onToast && onToast('Approved CMDB reconciliation');
                            }
                          }}
                        >
                          Approve CMDB sync
                        </button>
                        <button
                          className="btn btn-ghost btn-sm"
                          onClick=${() => {
                            if (isLive && onDecideApproval) {
                              onDecideApproval(a.id, false);
                            } else {
                              setDemoApproved((prev) => ({ ...prev, [a.id]: true }));
                              onToast && onToast('Declined CMDB change');
                            }
                          }}
                        >
                          Decline
                        </button>
                      </div>
                    </div>
                  `
                )}
              </${Panel}>
            </div>
          `
        : null}

      <!-- Unified Deduplicated Asset Inventory + 5 Discovery Methods -->
      <div className="g">
        <${Panel}
          className="c12"
          title="Deduplicated AI-classified asset inventory"
          sub=${`${filteredAssets.length} of ${data.total_assets} assets across agent-based, agentless, passive, outside-in & correlation channels`}
        >
          <div className="filters">
            <button aria-pressed=${methodFilter === 'all'} onClick=${() => setMethodFilter('all')}>
              All methods (${data.total_assets})
            </button>
            ${(data.methods || []).map(
              (m) => html`
                <button
                  key=${m.id}
                  aria-pressed=${methodFilter === m.id}
                  onClick=${() => setMethodFilter(methodFilter === m.id ? 'all' : m.id)}
                  title=${m.desc}
                >
                  ${m.label} (${m.count})
                </button>
              `
            )}
            <button
              aria-pressed=${flagFilter === 'shadow'}
              onClick=${() => setFlagFilter(flagFilter === 'shadow' ? 'all' : 'shadow')}
            >
              Shadow / Orphan
            </button>
            <button
              aria-pressed=${flagFilter === 'drift'}
              onClick=${() => setFlagFilter(flagFilter === 'drift' ? 'all' : 'drift')}
            >
              CMDB Drift
            </button>
            <input
              type="search"
              placeholder="Filter assets, owners, AI models, IPs..."
              value=${query}
              onInput=${(e) => setQuery(e.target.value)}
            />
          </div>

          ${filteredAssets.length
            ? html`
                <div className="logwrap">
                  <table className="logs inc">
                    <thead>
                      <tr>
                        <th>Asset</th>
                        <th>Domain</th>
                        <th>Method</th>
                        <th>AI Ownership & Sensitivity</th>
                        <th>Exposure Context</th>
                        <th>CMDB / Status</th>
                        <th>Risk</th>
                      </tr>
                    </thead>
                    <tbody>
                      ${filteredAssets.map(
                        (a) => html`
                          <tr
                            key=${a.id}
                            className="click"
                            onClick=${() => setSelectedAssetId(selectedAssetId === a.id ? null : a.id)}
                          >
                            <td>
                              <b>${a.name}</b>
                              <small title=${a.kind}>${a.kind_label || a.kind} · ${a.source}</small>
                            </td>
                            <td>
                              <span className="tag">
                                ${(data.domains.find((d) => d.id === a.domain) || {}).label || a.domain}
                              </span>
                            </td>
                            <td>${METHOD_LABEL[a.method] || a.method}</td>
                            <td>
                              <span>${a.owner}</span>
                              <small>${a.criticality} criticality · ${a.sensitivity}</small>
                            </td>
                            <td><small>${a.exposure}</small></td>
                            <td>
                              ${a.shadow
                                ? html`<span className="pill tone-orange">Shadow</span>`
                                : a.orphan
                                ? html`<span className="pill tone-amber">Orphan</span>`
                                : a.cmdb_synced
                                ? html`<span className="ok">CMDB synced</span>`
                                : html`<span className="warn">Drift pending</span>`}
                            </td>
                            <td className="num">
                              <span className=${a.risk_score >= 80 ? 'warn' : ''}>${a.risk_score}</span>
                            </td>
                          </tr>
                        `
                      )}
                    </tbody>
                  </table>
                </div>
              `
            : html`<${EmptyState} text="No assets matched these discovery filters." />`}
        </${Panel}>
      </div>
    </div>
  `;
}
