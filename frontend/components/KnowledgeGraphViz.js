import { html, useMemo, useState } from '../lib/html.js';
import { Icon } from '../lib/icons.js';

const TYPE_STYLE = {
  crown_jewel: { label: 'Crown Jewel', color: 'var(--pink)', ic: 'sparkles' },
  finding: { label: 'Finding / Weakness', color: 'var(--s-confirmed)', ic: 'incidents' },
  technique: { label: 'MITRE ATT&CK Technique', color: 'var(--s-suspected)', ic: 'intel' },
  pattern: { label: 'Privilege Pattern', color: 'var(--teal)', ic: 'bound' },
  identity: { label: 'Identity / Actor', color: 'var(--s-anomaly)', ic: 'lock' },
  case: { label: 'Open Case', color: 'var(--s-suspected)', ic: 'investigation' },
  asset: { label: 'Cloud / Infra Asset', color: 'var(--blue)', ic: 'cloud' },
  agent_consumer: { label: 'Fed SOC Agent', color: 'var(--s-resolved)', ic: 'agents' },
};

const REL_COLOR = {
  exposes: 'var(--s-confirmed)',
  impacts: 'var(--s-confirmed)',
  technique: 'var(--s-suspected)',
  acts_on: 'var(--s-anomaly)',
  guards: 'var(--blue)',
  monitors: 'var(--teal)',
  deployed_on: 'var(--s-predictive)',
  monitored_by: 'var(--teal)',
  feeds: 'var(--s-resolved)',
};

const LENSES = [
  ['all', 'Full Knowledge Graph'],
  ['chains', 'Attack Chains & Choke Points'],
  ['privilege', 'Privileged vs Non-Privileged'],
  ['crown', 'AI & Data Crown Jewels'],
  ['threats', 'Findings & Actors'],
];

// A finding node's id is `fnd:<finding id>`; returns the finding id, or null for any other node.
export function findingIdOfNode(node) {
  if (!node || node.node_type !== 'finding') return null;
  const id = String(node.id || '');
  return id.startsWith('fnd:') ? id.slice(4) : node.label || null;
}

export function KnowledgeGraphViz({ kg, isLive, onRebuildKg, onOpenFinding }) {
  const [lens, setLens] = useState('all');
  const [selectedId, setSelectedId] = useState(null);
  const [rebuilding, setRebuilding] = useState(false);

  const layout = useMemo(() => {
    const rawNodes = (kg && kg.nodes) || [];
    const rawEdges = (kg && kg.edges) || [];
    const chokes = new Set(((kg && kg.choke_points) || []).map((c) => c.id));
    const feeds = (kg && kg.agent_feeds) || [];
    const chainNodeIds = new Set();
    ((kg && kg.chains) || []).forEach((c) => (c.path_ids || []).forEach((id) => chainNodeIds.add(id)));

    const byId = new Map(rawNodes.map((n) => [n.id, n]));

    // Pick prioritized representative nodes per column so the visual graph stays crisp & readable even at 115+ nodes
    const col0 = []; // Findings, Actors, External Entry
    const col1 = []; // Choke points & Core Compute/Assets
    const col2 = []; // Crown Jewels (AI & Data)
    const col3 = []; // Downstream SOC Agents Fed

    const matchLens = (n) => {
      if (lens === 'chains') return chainNodeIds.has(n.id) || chokes.has(n.id) || n.crown_jewel;
      if (lens === 'privilege') return n.node_type === 'identity' || n.node_type === 'pattern' || n.domain === 'identities';
      if (lens === 'crown') return n.crown_jewel || n.domain === 'ai_assets' || n.domain === 'data_assets';
      if (lens === 'threats') return n.node_type === 'finding' || n.node_type === 'identity' || n.node_type === 'case';
      return true;
    };

    const scoreNode = (n) =>
      (chokes.has(n.id) ? 500 : 0) +
      (chainNodeIds.has(n.id) ? 250 : 0) +
      (n.crown_jewel ? 180 : 0) +
      (n.risk_score || 0);

    const sorted = [...rawNodes].filter(matchLens).sort((a, b) => scoreNode(b) - scoreNode(a));

    // Also include direct graph neighbors of selected lens nodes if 'crown', 'threats', or 'privilege'
    if (lens === 'crown' || lens === 'threats' || lens === 'privilege') {
      const baseIds = new Set(sorted.map((n) => n.id));
      rawEdges.forEach((e) => {
        if (baseIds.has(e.from) && byId.has(e.to) && !baseIds.has(e.to)) {
          sorted.push(byId.get(e.to));
          baseIds.add(e.to);
        } else if (baseIds.has(e.to) && byId.has(e.from) && !baseIds.has(e.from)) {
          sorted.push(byId.get(e.from));
          baseIds.add(e.from);
        }
      });
    }

    const placed = new Set();
    sorted.forEach((n) => {
      if (placed.has(n.id)) return;
      if (n.node_type === 'finding' || n.node_type === 'identity' || n.node_type === 'case' || n.node_type === 'technique' || n.node_type === 'pattern' || n.domain === 'easm') {
        if (col0.length < 7) {
          col0.push(n);
          placed.add(n.id);
        }
      } else if (n.crown_jewel || n.domain === 'ai_assets' || n.domain === 'data_assets') {
        if (col2.length < 7) {
          col2.push(n);
          placed.add(n.id);
        }
      } else if (col1.length < 7) {
        col1.push(n);
        placed.add(n.id);
      }
    });

    // If any column is sparse, keep remaining high-value chain items visible cleanly
    feeds.slice(0, 6).forEach((f, idx) => {
      col3.push({
        id: `feed:${f.agent}`,
        label: f.agent,
        node_type: 'agent_consumer',
        domain: 'agent',
        kind: 'SOC Agent Consumer',
        exposure: f.reads,
        owner: f.effect,
        risk_score: 100 - idx * 5,
        crown_jewel: false,
      });
    });

    const cols = [col0, col1, col2, col3];
    const maxRows = Math.max(3, ...cols.map((c) => c.length));
    const W = 1120;
    const rowH = 62;
    const topPad = 44;
    const H = topPad + maxRows * rowH + 22;
    const colX = [132, 412, 696, 984];
    const nodeW = 216;
    const nodeH = 46;

    const pos = new Map();
    cols.forEach((col, ci) => {
      const span = H - topPad - 12;
      const step = col.length ? span / col.length : span;
      col.forEach((n, ri) => {
        const y = topPad + ri * step + step / 2;
        pos.set(n.id, { x: colX[ci], y, node: n, col: ci });
      });
    });

    // Build visible edges between positioned graph nodes
    const visEdges = rawEdges
      .filter((e) => pos.has(e.from) && pos.has(e.to))
      .map((e) => ({ ...e, synthetic: false }));

    // Connect top crown jewels / choke points -> SOC agents fed
    const feedTargets = [...col2.slice(0, 4), ...col1.slice(0, 2)];
    col3.forEach((agNode, idx) => {
      if (feedTargets.length) {
        const src = feedTargets[idx % feedTargets.length];
        visEdges.push({ from: src.id, to: agNode.id, rel: 'feeds', synthetic: true });
      }
    });

    return { pos, visEdges, W, H, nodeW, nodeH, chokes };
  }, [kg, lens]);

  const selectedNode = useMemo(() => {
    if (!selectedId) return null;
    const entry = layout.pos.get(selectedId);
    return entry ? entry.node : null;
  }, [selectedId, layout]);

  const selectedRelations = useMemo(() => {
    if (!selectedId) return [];
    return layout.visEdges.filter((e) => e.from === selectedId || e.to === selectedId);
  }, [selectedId, layout]);

  const connectedSet = useMemo(() => {
    if (!selectedId) return null;
    const s = new Set([selectedId]);
    selectedRelations.forEach((e) => {
      s.add(e.from);
      s.add(e.to);
    });
    return s;
  }, [selectedId, selectedRelations]);

  const handleRebuild = async () => {
    if (!onRebuildKg) return;
    setRebuilding(true);
    try {
      await onRebuildKg();
    } finally {
      setRebuilding(false);
    }
  };

  return html`
    <div className="kg-viz">
      <div className="kg-toolbar">
        <div className="filters" style=${{ marginBottom: 0 }}>
          ${LENSES.map(
            ([id, label]) => html`
              <button key=${id} aria-pressed=${lens === id} onClick=${() => { setLens(id); setSelectedId(null); }}>
                ${label}
              </button>
            `
          )}
        </div>
        <div className="kg-actions">
          ${selectedId
            ? html`<button className="btn btn-ghost btn-sm" onClick=${() => setSelectedId(null)}>Clear focus</button>`
            : null}
          ${isLive && onRebuildKg
            ? html`<button className="btn btn-sm" onClick=${handleRebuild} disabled=${rebuilding}>
                <${Icon} name="refresh" />
                ${rebuilding ? 'Rebuilding graph...' : 'Rebuild live graph'}
              </button>`
            : null}
        </div>
      </div>

      <div className="ag-wrap kg-canvas-wrap">
        <svg
          className="ag kg-svg"
          viewBox=${`0 0 ${layout.W} ${layout.H}`}
          role="img"
          aria-label="Interactive Security Knowledge Graph showing findings, cloud assets, choke points, crown jewels and fed SOC agents"
        >
          <defs>
            <linearGradient id="kgGlow" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="var(--blue)" stopOpacity="0.16" />
              <stop offset="50%" stopColor="var(--pink)" stopOpacity="0.14" />
              <stop offset="100%" stopColor="var(--s-resolved)" stopOpacity="0.16" />
            </linearGradient>
          </defs>

          <rect x="0" y="34" width=${layout.W} height=${layout.H - 40} rx="14" fill="url(#kgGlow)" opacity="0.22" />

          <text className="col" x="132" y="20" textAnchor="middle">1. Threats · Actors · Entry</text>
          <text className="col" x="412" y="20" textAnchor="middle">2. Infra · Choke Points</text>
          <text className="col" x="696" y="20" textAnchor="middle">3. Crown Jewels (AI & Data)</text>
          <text className="col" x="984" y="20" textAnchor="middle">4. Agents Fed Live</text>

          ${layout.visEdges.map((e, idx) => {
            const p1 = layout.pos.get(e.from);
            const p2 = layout.pos.get(e.to);
            if (!p1 || !p2) return null;
            const halfW = layout.nodeW / 2;
            const sameCol = p1.col === p2.col;
            const x1 = sameCol ? p1.x + halfW : p1.x < p2.x ? p1.x + halfW : p1.x - halfW;
            const y1 = p1.y;
            const x2 = sameCol ? p2.x + halfW : p1.x < p2.x ? p2.x - halfW : p2.x + halfW;
            const y2 = p2.y;
            const d = sameCol
              ? `M${x1} ${y1} C${x1 + 52} ${y1}, ${x2 + 52} ${y2}, ${x2} ${y2}`
              : `M${x1} ${y1} C${(x1 + x2) / 2} ${y1}, ${(x1 + x2) / 2} ${y2}, ${x2} ${y2}`;

            const color = REL_COLOR[e.rel] || 'var(--blue)';
            const isSelEdge = connectedSet && (e.from === selectedId || e.to === selectedId);
            const isDim = connectedSet && !isSelEdge;

            return html`
              <g key=${`${e.from}-${e.to}-${e.rel}-${idx}`} className=${isDim ? 'dim' : ''}>
                <path
                  className=${`ag-e ${e.synthetic || isSelEdge ? 'live' : 'held'} ${isSelEdge ? 'sel' : ''}`}
                  style=${{ '--c': color }}
                  d=${d}
                />
                ${(isSelEdge || e.synthetic)
                  ? html`<circle r="2.8" fill=${color} opacity="0.9">
                      <animateMotion dur=${e.synthetic ? '2.2s' : '1.5s'} repeatCount="indefinite" path=${d} />
                    </circle>`
                  : null}
              </g>
            `;
          })}

          ${Array.from(layout.pos.values()).map(({ x, y, node }) => {
            const st = TYPE_STYLE[node.node_type] || TYPE_STYLE.asset;
            const isChoke = layout.chokes.has(node.id);
            const isSel = selectedId === node.id;
            const isDim = connectedSet && !connectedSet.has(node.id);
            const findingId = onOpenFinding ? findingIdOfNode(node) : null;
            const activate = () => (findingId ? onOpenFinding(findingId) : setSelectedId(isSel ? null : node.id));
            const rx = x - layout.nodeW / 2;
            const ry = y - layout.nodeH / 2;
            const sub = node.node_type === 'agent_consumer'
              ? (node.exposure || '').slice(0, 26)
              : isChoke
              ? `Choke point · ${node.domain || node.kind}`
              : (node.kind || node.domain || st.label).slice(0, 26);

            return html`
              <g
                key=${node.id}
                className=${`ag-n kg-node ${node.crown_jewel ? 'crown' : ''} ${isSel || isChoke ? 'hot' : ''} ${isDim ? 'dim' : ''}`}
                style=${{ '--c': st.color, cursor: 'pointer' }}
                tabIndex="0"
                role="button"
                aria-label=${findingId ? `Open finding ${findingId} in Findings` : `${node.label}: ${st.label}`}
                onClick=${activate}
                onKeyDown=${(ev) => (ev.key === 'Enter' || ev.key === ' ') && (ev.preventDefault(), activate())}
              >
                ${findingId ? html`<title>${`Open finding ${findingId}${node.title ? ` — ${node.title}` : ''}`}</title>` : null}
                <rect x=${rx} y=${ry} width=${layout.nodeW} height=${layout.nodeH} rx="10" />
                <circle cx=${rx + 14} cy=${y} r="4.5" fill=${st.color} />
                <text className="t" x=${rx + 26} y=${y - 3}>${String(node.label || '').slice(0, 21)}</text>
                <text className="s" x=${rx + 26} y=${y + 13}>${sub}</text>
              </g>
            `;
          })}
        </svg>
      </div>

      <div className="legend ag-legend" style=${{ marginTop: '12px' }}>
        <span className="l-dot" style=${{ '--c': 'var(--s-confirmed)' }}>Finding / Weakness</span>
        <span className="l-dot" style=${{ '--c': 'var(--s-suspected)' }}>MITRE ATT&CK</span>
        <span className="l-dot" style=${{ '--c': 'var(--s-anomaly)' }}>Identity / Actor</span>
        <span className="l-dot" style=${{ '--c': 'var(--blue)' }}>Infra / Choke Point</span>
        <span className="l-dot" style=${{ '--c': 'var(--pink)' }}>AI & Data Crown Jewel</span>
        <span className="l-dot" style=${{ '--c': 'var(--s-resolved)' }}>SOC Agent Fed</span>
      </div>

      ${selectedNode
        ? html`
            <div className="kg-inspector">
              <div className="kg-insp-head">
                <div>
                  <span className="tag" style=${{ color: (TYPE_STYLE[selectedNode.node_type] || TYPE_STYLE.asset).color }}>
                    ${(TYPE_STYLE[selectedNode.node_type] || TYPE_STYLE.asset).label}
                  </span>
                  <b>${selectedNode.label}</b>
                </div>
                <small className="num">${selectedRelations.length} connected edge(s)</small>
              </div>
              <p className="note" style=${{ marginTop: '6px' }}>
                ${selectedNode.title || selectedNode.exposure || selectedNode.kind || ''}
                ${selectedNode.owner ? ` · Owner / Effect: ${selectedNode.owner}` : ''}
              </p>
              ${selectedRelations.length
                ? html`
                    <div className="kg-rel-chips">
                      ${selectedRelations.slice(0, 8).map((r, i) => {
                        const otherId = r.from === selectedNode.id ? r.to : r.from;
                        const other = layout.pos.get(otherId)?.node;
                        const relFinding = onOpenFinding ? findingIdOfNode(other) : null;
                        if (relFinding) {
                          return html`
                            <button key=${i} className="tag kg-chip-link" title=${other.title || ''} onClick=${() => onOpenFinding(relFinding)}>
                              Open finding ${relFinding} →
                            </button>
                          `;
                        }
                        return html`
                          <span key=${i} className="tag">
                            ${r.from === selectedNode.id ? `-> ${r.rel} ->` : `<- ${r.rel} <-`} ${other ? other.label : otherId}
                          </span>
                        `;
                      })}
                    </div>
                  `
                : null}
            </div>
          `
        : null}
    </div>
  `;
}
