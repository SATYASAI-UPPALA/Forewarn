import { html, useEffect, useMemo, useRef, useState } from '../lib/html.js';
import { Icon } from '../lib/icons.js';
import { findingIdOfNode } from './KnowledgeGraphViz.js';

const FLOW_STAGES = [
  {
    id: 'discover',
    step: 1,
    label: '1. Live Azure Discovery',
    agents: ['AzureConnector', 'AssetDiscoveryAgent'],
    tone: 'blue',
    badge: '40+ Azure Assets',
    headline: 'Discover live Azure resources, RBAC principals & cloud telemetry',
    detail: 'AzureConnector pulls live Azure ARM resources, Storage, AI Foundry endpoints, NSGs, Defender assessments, and RBAC assignments.',
    nodesActive: ['agent_disc'],
  },
  {
    id: 'patterns',
    step: 2,
    label: '2. Privileged vs Non-Privileged Patterns',
    agents: ['IdentityBehaviourAgent', 'KnowledgeGraph'],
    tone: 'violet',
    badge: 'Priv vs Non-Priv',
    headline: 'Classify every Azure identity into Privileged or Non-Privileged patterns',
    detail: 'Owner / Contributor / KV Admin map to Privileged Escalation patterns; Reader / Security Reader map to Non-Privileged Least-Privilege baselines.',
    nodesActive: ['agent_disc', 'agent_kg'],
  },
  {
    id: 'vulns',
    step: 3,
    label: '3. Known Vulnerabilities & MITRE Mapping',
    agents: ['VulnExposureAgent', 'ThreatIntelAgent'],
    tone: 'orange',
    badge: 'CVEs & Defender',
    headline: 'Bind Azure Defender vulnerabilities & MITRE ATT&CK rules onto graph targets',
    detail: 'Open exposures (e.g. storage-account-demo public net, ai-endpoint-demo shared key) map to T1190, T1530, T1078.004 & T1021.001.',
    nodesActive: ['agent_kg', 'agent_vuln'],
  },
  {
    id: 'attack',
    step: 4,
    label: '4. Non-Privileged Attack Attempt',
    agents: ['BehaviourAgent', 'TriageAgent (NVIDIA NIM)', 'DomainInvestigators'],
    tone: 'red',
    badge: 'ATTACK DETECTED',
    headline: 'Non-privileged user targets a known vulnerable Azure endpoint — path lit up',
    detail: 'Knowledge Graph links the non-privileged actor -> vulnerable endpoint -> crown jewel; LangGraph spawns Triage (NVIDIA NIM) + Domain Investigators.',
    nodesActive: ['agent_triage', 'agent_inv'],
  },
  {
    id: 'block',
    step: 5,
    label: '5. Policy Gateway Blocks Path',
    agents: ['PolicyGateway', 'ContainmentAgent'],
    tone: 'green',
    badge: 'PATH SEVERED',
    headline: '3-Level Policy autonomously executes Level 2 block & pauses Level 3 for HITL',
    detail: 'ContainmentAgent triggers revoke_sessions + block_ip automatically (severing the red attack path into green), while reset_password queues in Approvals.',
    nodesActive: ['agent_policy', 'agent_contain'],
  },
  {
    id: 'verify',
    step: 6,
    label: '6. Verify & Learn Pattern',
    agents: ['VerificationAgent', 'KnowledgeBaseAgent'],
    tone: 'teal',
    badge: 'VERIFIED SAFE',
    headline: 'Independent Verification confirms threat stopped & stores new pattern',
    detail: 'VerificationAgent checks for post-block evasion; KnowledgeBaseAgent records the new Non-Privileged attack pattern across all proactive agents.',
    nodesActive: ['agent_verify', 'agent_kb'],
  },
];

const FLOW_NODES = [
  { id: 'agent_disc', x: 18, y: 26, w: 146, title: 'Azure Discovery', sub: 'Assets & RBAC roles', c: '#38BDF8' },
  { id: 'agent_kg', x: 186, y: 26, w: 158, title: 'Knowledge Graph', sub: 'Priv & Non-Priv patterns', c: '#A78BFA' },
  { id: 'agent_vuln', x: 366, y: 26, w: 154, title: 'Vuln & MITRE Map', sub: 'Defender + ATT&CK rules', c: '#FB923C' },
  { id: 'agent_triage', x: 542, y: 26, w: 162, title: 'Triage (NVIDIA NIM)', sub: 'Behaviour + verdict', c: '#F43F5E' },
  { id: 'agent_inv', x: 726, y: 26, w: 154, title: 'Investigators', sub: 'Parallel LangGraph fan-out', c: '#FBBF24' },
  { id: 'agent_policy', x: 248, y: 128, w: 174, title: '3-Level Policy Block', sub: 'L2 auto-block / L3 HITL', c: '#10B981' },
  { id: 'agent_contain', x: 452, y: 128, w: 176, title: 'Containment Agent', sub: 'revoke_sessions + block_ip', c: '#10B981' },
  { id: 'agent_verify', x: 658, y: 128, w: 162, title: 'Verify & KB Learn', sub: 'Confirms cut + saves rule', c: '#2DD4BF' },
];

const FLOW_EDGES = [
  ['agent_disc', 'agent_kg'],
  ['agent_kg', 'agent_vuln'],
  ['agent_vuln', 'agent_triage'],
  ['agent_triage', 'agent_inv'],
  ['agent_inv', 'agent_policy'],
  ['agent_policy', 'agent_contain'],
  ['agent_contain', 'agent_verify'],
];

function anchorForNode(n) {
  if (n.node_type === 'pattern') {
    return n.privilege_tier === 'privileged' ? [0.16, 0.24] : [0.16, 0.75];
  }
  if (n.node_type === 'identity' || n.domain === 'identities') {
    return n.privilege_tier === 'privileged' ? [0.22, 0.27] : [0.22, 0.74];
  }
  if (n.node_type === 'technique' || n.node_type === 'finding' || n.node_type === 'case') {
    return [0.49, 0.49];
  }
  if (n.node_type === 'crown_jewel' || n.crown_jewel) {
    return [0.85, 0.36];
  }
  return [0.69, 0.58];
}

function colorForNode(n) {
  if (n.node_type === 'crown_jewel' || n.crown_jewel) return '#E879F9';
  if (n.node_type === 'technique') return '#FB923C';
  if (n.node_type === 'finding' || n.node_type === 'case') return '#F43F5E';
  if (n.node_type === 'pattern') return n.privilege_tier === 'privileged' ? '#A78BFA' : '#2DD4BF';
  if (n.node_type === 'identity' || n.domain === 'identities') {
    return n.privilege_tier === 'privileged' ? '#FBBF24' : '#38BDF8';
  }
  return '#60A5FA';
}

export function LiveAzureAttackCanvas({ kg, liveData, onTriggerLiveAttack, onRebuildKg, onOpenFinding }) {
  const [stageIdx, setStageIdx] = useState(3); // Default to Stage 4 so the attack path is immediately expressive
  const [playing, setPlaying] = useState(false);
  const [launching, setLaunching] = useState(false);
  const [hoverInfo, setHoverInfo] = useState(null);

  const canvasRef = useRef(null);
  const physRef = useRef({});
  const stageRef = useRef(stageIdx);
  stageRef.current = stageIdx;

  // Auto-advance play loop
  useEffect(() => {
    if (!playing) return undefined;
    const t = setInterval(() => {
      setStageIdx((i) => (i + 1) % FLOW_STAGES.length);
    }, 2600);
    return () => clearInterval(t);
  }, [playing]);

  // Select representative real Azure nodes so canvas stays smooth (up to ~65 nodes)
  const graphData = useMemo(() => {
    const rawNodes = (kg && kg.nodes) || [];
    const rawEdges = (kg && kg.edges) || [];
    if (!rawNodes.length) return { nodes: [], edges: [], attackChain: [] };

    const priorityScore = (n) =>
      (n.node_type === 'pattern' ? 900 : 0) +
      (n.node_type === 'crown_jewel' ? 750 : 0) +
      (n.node_type === 'technique' ? 720 : 0) +
      (n.node_type === 'finding' || n.node_type === 'case' ? 680 : 0) +
      (n.node_type === 'identity' ? 620 : 0) +
      (n.risk_score || 0);

    const sorted = [...rawNodes].sort((a, b) => priorityScore(b) - priorityScore(a));
    const picked = [];
    const counts = { priv: 0, nonpriv: 0, asset: 0 };
    for (const n of sorted) {
      if (picked.length >= 64) break;
      if (n.node_type === 'identity') {
        const isPriv = n.privilege_tier === 'privileged';
        if (isPriv && counts.priv >= 9) continue;
        if (!isPriv && counts.nonpriv >= 9) continue;
        if (isPriv) counts.priv += 1;
        else counts.nonpriv += 1;
      } else if (n.node_type === 'asset') {
        if (counts.asset >= 12) continue;
        counts.asset += 1;
      }
      picked.push(n);
    }

    const pickedIds = new Set(picked.map((n) => n.id));
    const visEdges = rawEdges.filter((e) => pickedIds.has(e.from) && pickedIds.has(e.to));

    // Pick or construct an end-to-end Non-Privileged -> Finding/MITRE -> Crown Jewel chain
    let attackChain = [];
    const nonPrivActor = picked.find((n) => n.node_type === 'identity' && n.privilege_tier !== 'privileged' && !String(n.id).startsWith('id:azure-sp:'))
      || picked.find((n) => n.node_type === 'identity' && n.privilege_tier !== 'privileged');
    const nonPrivPat = picked.find((n) => n.id === 'pat:nonpriv:anomaly' || n.id === 'pat:nonpriv:reader');
    const vulnNode = picked.find((n) => n.node_type === 'finding') || picked.find((n) => n.node_type === 'technique');
    const techNode = picked.find((n) => n.node_type === 'technique');
    const crownNode = picked.find((n) => n.node_type === 'crown_jewel' && /res|uc3|storage|ai|foundry|kv/i.test(n.label || ''))
      || picked.find((n) => n.node_type === 'crown_jewel');

    const chainCandidates = [nonPrivActor, nonPrivPat, vulnNode, techNode, crownNode].filter(Boolean);
    const seenC = new Set();
    chainCandidates.forEach((n) => {
      if (!seenC.has(n.id)) {
        seenC.add(n.id);
        attackChain.push(n.id);
      }
    });

    if (attackChain.length < 3 && (kg && kg.chains || []).length) {
      const firstChain = kg.chains[0].path_ids || [];
      if (firstChain.every((id) => pickedIds.has(id))) {
        attackChain = firstChain;
      }
    }

    return { nodes: picked, edges: visEdges, attackChain };
  }, [kg]);

  const dataRef = useRef(graphData);
  dataRef.current = graphData;

  // Force-directed animation loop (matches /demo smooth look & feel inside dark/light Main UI)
  useEffect(() => {
    const cv = canvasRef.current;
    if (!cv) return undefined;
    const ctx = cv.getContext('2d');
    let rafId = 0;

    const resize = () => {
      const rect = cv.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      const dpr = window.devicePixelRatio || 1;
      cv.width = Math.round(rect.width * dpr);
      cv.height = Math.round(rect.height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();
    window.addEventListener('resize', resize);

    const tick = (now) => {
      const rect = cv.getBoundingClientRect();
      const W = rect.width || 720;
      const H = rect.height || 400;
      const { nodes, edges, attackChain } = dataRef.current;
      const pos = physRef.current;
      const stIdx = stageRef.current;
      const st = FLOW_STAGES[stIdx] || FLOW_STAGES[0];
      const isLight = document.documentElement.getAttribute('data-theme') === 'light';

      // Init physics state for new nodes
      nodes.forEach((n, idx) => {
        if (!pos[n.id]) {
          const [ax, ay] = anchorForNode(n);
          const ang = (idx * 2.39996) % (Math.PI * 2);
          pos[n.id] = {
            x: ax * W + Math.cos(ang) * 34,
            y: ay * H + Math.sin(ang) * 34,
            vx: 0,
            vy: 0,
          };
        }
      });

      // Repulsion + edge attraction + cluster anchor pull
      for (let i = 0; i < nodes.length; i += 1) {
        const a = pos[nodes[i].id];
        if (!a) continue;
        for (let j = i + 1; j < nodes.length; j += 1) {
          const b = pos[nodes[j].id];
          if (!b) continue;
          let dx = a.x - b.x;
          let dy = a.y - b.y;
          if (Math.abs(dx) + Math.abs(dy) < 0.5) {
            dx = 0.6;
            dy = -0.6;
          }
          const d2 = dx * dx + dy * dy + 1;
          if (d2 > 18000) continue;
          const f = 55 / d2;
          a.vx += dx * f;
          a.vy += dy * f;
          b.vx -= dx * f;
          b.vy -= dy * f;
        }
      }

      edges.forEach((e) => {
        const a = pos[e.from];
        const b = pos[e.to];
        if (!a || !b) return;
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const d = Math.sqrt(dx * dx + dy * dy) + 0.1;
        const f = (d - 75) * 0.002;
        a.vx += (dx / d) * f;
        a.vy += (dy / d) * f;
        b.vx -= (dx / d) * f;
        b.vy -= (dy / d) * f;
      });

      nodes.forEach((n) => {
        const p = pos[n.id];
        if (!p) return;
        const [ax, ay] = anchorForNode(n);
        p.vx += (ax * W - p.x) * 0.032;
        p.vy += (ay * H - p.y) * 0.032;
        p.vx = Math.max(-4, Math.min(4, p.vx * 0.78));
        p.vy = Math.max(-4, Math.min(4, p.vy * 0.78));
        p.x = Math.max(26, Math.min(W - 26, p.x + p.vx));
        p.y = Math.max(28, Math.min(H - 26, p.y + p.vy));
      });

      // Clear & draw background zone labels
      ctx.clearRect(0, 0, W, H);
      const zoneLabels = [
        ['PRIVILEGED PATTERNS', 0.17, 0.08],
        ['NON-PRIVILEGED PATTERNS', 0.17, 0.94],
        ['VULNERABILITIES & MITRE', 0.49, 0.08],
        ['LIVE AZURE CROWN JEWELS', 0.84, 0.08],
      ];
      ctx.font = '700 10px Inter, Segoe UI, sans-serif';
      ctx.textAlign = 'center';
      ctx.fillStyle = isLight ? 'rgba(15, 23, 42, 0.48)' : 'rgba(148, 163, 184, 0.56)';
      zoneLabels.forEach(([lbl, zx, zy]) => ctx.fillText(lbl, zx * W, zy * H));

      // Draw regular KG edges
      edges.forEach((e) => {
        const a = pos[e.from];
        const b = pos[e.to];
        if (!a || !b) return;
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(b.x, b.y);
        ctx.setLineDash(e.rel === 'technique' ? [3, 4] : []);
        ctx.strokeStyle = isLight ? 'rgba(100, 116, 139, 0.24)' : 'rgba(148, 163, 184, 0.16)';
        ctx.lineWidth = 1;
        ctx.stroke();
      });
      ctx.setLineDash([]);

      // Draw active End-to-End Attack / Block Path overlay
      const showAttack = st.step >= 4 && attackChain.length >= 2;
      const isBlocked = st.step >= 5;
      if (showAttack) {
        for (let i = 0; i < attackChain.length - 1; i += 1) {
          const a = pos[attackChain[i]];
          const b = pos[attackChain[i + 1]];
          if (!a || !b) continue;
          const col = isBlocked ? '#10B981' : '#F43F5E';
          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(b.x, b.y);
          ctx.setLineDash(isBlocked ? [6, 5] : [10, 6]);
          ctx.lineDashOffset = -(now / 36);
          ctx.strokeStyle = col;
          ctx.lineWidth = 2.8;
          ctx.shadowColor = col;
          ctx.shadowBlur = 12;
          ctx.stroke();
          ctx.shadowBlur = 0;
          ctx.setLineDash([]);

          // Flowing packet dot along active segment
          const prog = ((now / (isBlocked ? 2200 : 1200) + i * 0.25) % 1);
          const px = a.x + (b.x - a.x) * prog;
          const py = a.y + (b.y - a.y) * prog;
          ctx.beginPath();
          ctx.arc(px, py, 3.6, 0, Math.PI * 2);
          ctx.fillStyle = isBlocked ? '#34D399' : '#FB7185';
          ctx.fill();

          // Shield cut badge on the final hop when blocked
          if (isBlocked && i === attackChain.length - 2) {
            const mx = (a.x + b.x) / 2;
            const my = (a.y + b.y) / 2;
            ctx.fillStyle = '#065F46';
            ctx.beginPath();
            ctx.roundRect(mx - 38, my - 10, 76, 20, 6);
            ctx.fill();
            ctx.strokeStyle = '#34D399';
            ctx.lineWidth = 1.2;
            ctx.stroke();
            ctx.fillStyle = '#ECFDF5';
            ctx.font = '700 9.5px Inter, Segoe UI, sans-serif';
            ctx.textAlign = 'center';
            ctx.fillText('BLOCKED', mx, my + 3.5);
          }
        }
      }

      // Draw KG nodes
      const chainSet = new Set(attackChain);
      nodes.forEach((n) => {
        const p = pos[n.id];
        if (!p) return;
        const onChain = showAttack && chainSet.has(n.id);
        const stageHighlight =
          (st.step === 1 && (n.node_type === 'asset' || n.node_type === 'crown_jewel')) ||
          (st.step === 2 && (n.node_type === 'pattern' || n.node_type === 'identity')) ||
          (st.step === 3 && (n.node_type === 'finding' || n.node_type === 'technique')) ||
          onChain;
        const r = n.node_type === 'pattern' ? 9 : n.node_type === 'crown_jewel' ? 9 : n.node_type === 'finding' || n.node_type === 'technique' ? 7.5 : 6;
        const c = colorForNode(n);

        if (stageHighlight || (n.risk_score || 0) >= 75) {
          ctx.beginPath();
          ctx.arc(p.x, p.y, r + 5 + 2.2 * Math.sin(now / 260), 0, Math.PI * 2);
          ctx.fillStyle = onChain && !isBlocked
            ? 'rgba(244, 63, 94, 0.25)'
            : onChain && isBlocked
              ? 'rgba(16, 185, 129, 0.24)'
              : `${c}28`;
          ctx.fill();
        }

        ctx.beginPath();
        ctx.arc(p.x, p.y, r, 0, Math.PI * 2);
        ctx.fillStyle = c;
        ctx.fill();
        if (onChain) {
          ctx.strokeStyle = isBlocked ? '#34D399' : '#FDA4AF';
          ctx.lineWidth = 2;
          ctx.stroke();
        }

        if (n.node_type === 'pattern' || n.node_type === 'crown_jewel' || n.node_type === 'technique' || onChain) {
          const lbl = String(n.label || n.id);
          const shortLbl = lbl.length > 24 ? `${lbl.slice(0, 23)}…` : lbl;
          ctx.font = '600 10px Inter, Segoe UI, sans-serif';
          ctx.textAlign = 'center';
          ctx.fillStyle = isLight ? '#0F172A' : '#E2E8F0';
          ctx.fillText(shortLbl, p.x, p.y + r + 12);
        }
      });

      rafId = requestAnimationFrame(tick);
    };

    rafId = requestAnimationFrame(tick);
    return () => {
      cancelAnimationFrame(rafId);
      window.removeEventListener('resize', resize);
    };
  }, []);

  // Nearest node within 16px of the pointer (nearest, so overlapping nodes resolve to the one under the cursor;
  // the margin keeps slowly drifting nodes easy to click)
  const nodeAt = (ev) => {
    const cv = canvasRef.current;
    if (!cv) return null;
    const r = cv.getBoundingClientRect();
    const x = ev.clientX - r.left;
    const y = ev.clientY - r.top;
    const pos = physRef.current;
    let best = null;
    let bestD = 256;
    for (const n of graphData.nodes) {
      const p = pos[n.id];
      if (!p) continue;
      const d = (p.x - x) ** 2 + (p.y - y) ** 2;
      if (d <= bestD) {
        bestD = d;
        best = n;
      }
    }
    return best ? { n: best, x, y, r } : null;
  };

  const handleMouseMove = (ev) => {
    const hit = nodeAt(ev);
    setHoverInfo(
      hit
        ? { n: hit.n, x: Math.min(hit.x + 12, Math.max(12, hit.r.width - 260)), y: Math.min(hit.y + 12, Math.max(12, hit.r.height - 110)) }
        : null
    );
  };

  const handleClick = (ev) => {
    if (!onOpenFinding) return;
    const hit = nodeAt(ev);
    const fid = hit && findingIdOfNode(hit.n);
    if (fid) onOpenFinding(fid);
  };

  const curStage = FLOW_STAGES[stageIdx] || FLOW_STAGES[0];
  const activeSet = new Set(curStage.nodesActive);

  const handleRunLiveAttack = async () => {
    if (!onTriggerLiveAttack || launching) return;
    setLaunching(true);
    setPlaying(false);
    setStageIdx(3); // Stage 4: Attack Detected
    try {
      await onTriggerLiveAttack();
      setTimeout(() => setStageIdx(4), 1700); // Stage 5: Policy Block
      setTimeout(() => setStageIdx(5), 3400); // Stage 6: Verify & Learn
    } finally {
      setLaunching(false);
    }
  };

  const privCount = ((kg && kg.identity_summary) || {}).privileged_count || 0;
  const nonPrivCount = ((kg && kg.identity_summary) || {}).non_privileged_count || 0;
  const vulnCount = ((kg && kg.nodes) || []).filter((n) => n.node_type === 'finding').length;

  return html`
    <div>
      <div className="filters" style=${{ marginBottom: '12px', justifyContent: 'space-between', alignItems: 'center' }}>
        <div style=${{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
          <button className="btn btn-sm" onClick=${() => setPlaying((p) => !p)}>
            ${playing ? '⏸ Pause Flow' : '▶ Auto-Play End-to-End Flow'}
          </button>
          <button className="btn btn-ghost btn-sm" onClick=${() => { setPlaying(false); setStageIdx((i) => (i - 1 + FLOW_STAGES.length) % FLOW_STAGES.length); }}>
            ◀ Prev Step
          </button>
          <button className="btn btn-ghost btn-sm" onClick=${() => { setPlaying(false); setStageIdx((i) => (i + 1) % FLOW_STAGES.length); }}>
            Next Step ▶
          </button>
          ${onTriggerLiveAttack
            ? html`<button className="btn btn-sm" style=${{ background: 'var(--s-confirmed)', borderColor: 'var(--s-confirmed)', color: '#fff' }} disabled=${launching} onClick=${handleRunLiveAttack}>
                ${launching ? 'Ingesting Attack...' : '⚡ Trigger Live Non-Privileged Attack & Block'}
              </button>`
            : null}
          ${onRebuildKg
            ? html`<button className="btn btn-ghost btn-sm" onClick=${onRebuildKg}>
                <${Icon} name="refresh" /> Rebuild KG
              </button>`
            : null}
        </div>
        <div style=${{ display: 'flex', gap: '10px', fontSize: '12px', color: 'var(--muted)' }}>
          <span><b>${privCount}</b> Privileged</span>
          <span><b>${nonPrivCount}</b> Non-Privileged</span>
          <span><b>${vulnCount}</b> Live Vulns</span>
          <span><b>${(kg && kg.chain_count) || 0}</b> Chains</span>
        </div>
      </div>

      <div style=${{ position: 'relative', borderRadius: '14px', border: '1px solid var(--line)', background: 'var(--bg-elev)', overflow: 'hidden' }}>
        <canvas
          ref=${canvasRef}
          onMouseMove=${handleMouseMove}
          onClick=${handleClick}
          onMouseLeave=${() => setHoverInfo(null)}
          style=${{ width: '100%', height: '380px', display: 'block', cursor: hoverInfo ? 'pointer' : 'default' }}
        ></canvas>
        ${hoverInfo
          ? html`
              <div style=${{
                position: 'absolute',
                left: `${hoverInfo.x}px`,
                top: `${hoverInfo.y}px`,
                maxWidth: '250px',
                background: 'var(--panel-2)',
                border: '1px solid var(--line-2)',
                borderRadius: '10px',
                padding: '9px 11px',
                fontSize: '11.5px',
                pointerEvents: 'none',
                boxShadow: 'var(--overlay-shadow)',
              }}>
                <b style=${{ display: 'block', marginBottom: '2px' }}>${hoverInfo.n.label}</b>
                <div style=${{ color: 'var(--muted)', marginBottom: '4px' }}>
                  ${hoverInfo.n.kind || hoverInfo.n.node_type}${hoverInfo.n.privilege_tier ? ` · ${hoverInfo.n.privilege_tier}` : ''}
                </div>
                ${(hoverInfo.n.roles || []).length
                  ? html`<div style=${{ color: 'var(--blue)' }}>Roles: ${(hoverInfo.n.roles || []).join(', ')}</div>`
                  : null}
                ${hoverInfo.n.exposure ? html`<div style=${{ color: 'var(--muted)' }}>${hoverInfo.n.exposure}</div>` : null}
                ${hoverInfo.n.node_type === 'finding' && hoverInfo.n.title
                  ? html`<div style=${{ color: 'var(--text)' }}>${hoverInfo.n.title}</div>`
                  : null}
                <div className="num" style=${{ marginTop: '3px', color: 'var(--strong)' }}>Risk score: ${hoverInfo.n.risk_score || 40}</div>
                ${onOpenFinding && hoverInfo.n.node_type === 'finding'
                  ? html`<div style=${{ marginTop: '4px', color: 'var(--blue)', fontWeight: 600 }}>Click to open finding details →</div>`
                  : null}
              </div>
            `
          : null}
        <div className="legend" style=${{ padding: '8px 14px', borderTop: '1px solid var(--line)', display: 'flex', flexWrap: 'wrap', gap: '12px', fontSize: '11.5px' }}>
          <span><i style=${{ background: '#FBBF24' }}></i>Privileged User</span>
          <span><i style=${{ background: '#A78BFA' }}></i>Privileged Pattern</span>
          <span><i style=${{ background: '#38BDF8' }}></i>Non-Privileged User</span>
          <span><i style=${{ background: '#2DD4BF' }}></i>Non-Priv Pattern</span>
          <span><i style=${{ background: '#F43F5E' }}></i>Vulnerability</span>
          <span><i style=${{ background: '#FB923C' }}></i>MITRE ATT&CK</span>
          <span><i style=${{ background: '#E879F9' }}></i>Crown Jewel</span>
          <span style=${{ color: '#F43F5E' }}>━━ Attack Path</span>
          <span style=${{ color: '#10B981' }}>┅ Blocked / Path Cut</span>
        </div>
      </div>

      <div style=${{ marginTop: '14px', padding: '14px', borderRadius: '14px', border: '1px solid var(--line)', background: 'var(--panel)' }}>
        <div style=${{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px', marginBottom: '10px' }}>
          <div>
            <span className=${`pill tone-${curStage.tone}`} style=${{ marginRight: '8px' }}>${curStage.badge}</span>
            <b>${curStage.headline}</b>
            <p style=${{ margin: '4px 0 0', fontSize: '12.5px', color: 'var(--muted)' }}>${curStage.detail}</p>
          </div>
        </div>

        <div className="filters" role="tablist" aria-label="End-to-end flow steps" style=${{ marginBottom: '12px' }}>
          ${FLOW_STAGES.map(
            (st, idx) => html`
              <button
                key=${st.id}
                role="tab"
                aria-selected=${idx === stageIdx}
                className=${idx === stageIdx ? 'btn btn-sm' : 'btn btn-ghost btn-sm'}
                onClick=${() => { setPlaying(false); setStageIdx(idx); }}
              >
                ${st.label}
              </button>
            `
          )}
        </div>

        <div className="ag-wrap">
          <svg viewBox="0 0 900 205" style=${{ width: '100%', height: 'auto', display: 'block' }} role="img" aria-label="End-to-end Agent Flowchart">
            ${FLOW_EDGES.map(([u, v], i) => {
              const a = FLOW_NODES.find((x) => x.id === u);
              const b = FLOW_NODES.find((x) => x.id === v);
              if (!a || !b) return null;
              const x1 = a.x + a.w / 2;
              const y1 = a.y + 27;
              const x2 = b.x + b.w / 2;
              const y2 = b.y + 27;
              const pathD = a.y === b.y
                ? `M${a.x + a.w} ${y1} L${b.x} ${y2}`
                : `M${x1} ${a.y + 54} C${x1} ${(y1 + y2) / 2},${x2} ${(y1 + y2) / 2},${x2} ${b.y}`;
              const isActive = activeSet.has(u) || activeSet.has(v);
              const col = curStage.step >= 5 && (u === 'agent_policy' || v === 'agent_contain' || v === 'agent_verify') ? '#10B981' : isActive ? '#38BDF8' : 'rgba(148, 163, 184, 0.25)';
              return html`
                <g key=${`${u}-${v}`}>
                  <path d=${pathD} fill="none" stroke=${col} strokeWidth=${isActive ? 2.4 : 1.3} strokeDasharray=${isActive ? '6 4' : 'none'} />
                  ${isActive
                    ? html`<circle r="3.4" fill=${col}>
                        <animateMotion dur="1.4s" repeatCount="indefinite" path=${pathD} />
                      </circle>`
                    : null}
                </g>
              `;
            })}
            ${FLOW_NODES.map((n) => {
              const isOn = activeSet.has(n.id);
              const isPast = curStage.step >= 5 && ['agent_policy', 'agent_contain'].includes(n.id);
              return html`
                <g key=${n.id} style=${{ cursor: 'pointer' }} onClick=${() => {
                  const targetIdx = FLOW_STAGES.findIndex((s) => s.nodesActive.includes(n.id));
                  if (targetIdx >= 0) { setPlaying(false); setStageIdx(targetIdx); }
                }}>
                  <rect
                    x=${n.x}
                    y=${n.y}
                    width=${n.w}
                    height="54"
                    rx="11"
                    fill="var(--panel-2)"
                    stroke=${isOn ? n.c : isPast ? '#10B981' : 'rgba(148, 163, 184, 0.22)'}
                    strokeWidth=${isOn ? 2.4 : 1.1}
                  />
                  <circle cx=${n.x + 14} cy=${n.y + 18} r="4.5" fill=${isOn || isPast ? n.c : '#64748B'} />
                  <text x=${n.x + 25} y=${n.y + 22} fill="var(--strong)" fontSize="11.5" fontWeight="700" fontFamily="Inter, Segoe UI, sans-serif">${n.title}</text>
                  <text x=${n.x + 12} y=${n.y + 40} fill="var(--muted)" fontSize="10" fontFamily="Inter, Segoe UI, sans-serif">${n.sub}</text>
                </g>
              `;
            })}
          </svg>
        </div>
      </div>
    </div>
  `;
}
