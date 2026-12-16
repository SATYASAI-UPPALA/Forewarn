import { html, useState, useEffect, useRef } from '../lib/html.js';
import { R_NODES, R_EDGES, R_STEPS, STATES } from '../data/demoData.js';

export function HeroReplay({ autoPlay = true }) {
  const [stepIdx, setStepIdx] = useState(0);
  const [playing, setPlaying] = useState(autoPlay);
  const logRef = useRef(null);

  useEffect(() => {
    if (!playing) return;
    if (stepIdx >= R_STEPS.length - 1) {
      setPlaying(false);
      return;
    }
    const timer = setTimeout(() => {
      setStepIdx((i) => Math.min(R_STEPS.length - 1, i + 1));
    }, 1350);
    return () => clearTimeout(timer);
  }, [playing, stepIdx]);

  useEffect(() => {
    if (logRef.current) {
      logRef.current.scrollTop = logRef.current.scrollHeight;
    }
  }, [stepIdx]);

  const activeSteps = R_STEPS.slice(0, stepIdx + 1);
  const onNodes = new Set();
  const onEdges = new Set();
  let hotNode = null;
  let safeNode = null;
  let state = null;
  let stateLabel = null;

  activeSteps.forEach((s) => {
    (s.n || []).forEach((id) => onNodes.add(id));
    (s.e || []).forEach((id) => onEdges.add(id));
    if (s.hot) hotNode = s.hot;
    if (s.safe) {
      safeNode = s.safe;
      hotNode = null;
    }
    if (s.state) {
      state = s.state;
      stateLabel = s.stateLabel || (STATES[s.state] && STATES[s.state].label);
    }
  });

  const replay = () => {
    setStepIdx(0);
    setPlaying(true);
  };

  return html`
    <div className="replay">
      <div className="replay-head">
        <strong>Case F-1042: unknown exploit on the customer portal</strong>
        ${state
          ? html`<span className=${`chip st-${state}`}>${stateLabel}</span>`
          : html`<span className="chip">Starting</span>`}
        <div className="replay-ctrls">
          <button
            className="btn btn-ghost btn-sm"
            onClick=${() => setStepIdx((i) => Math.max(0, i - 1))}
            disabled=${stepIdx === 0}
          >
            Prev
          </button>
          <button
            className="btn btn-ghost btn-sm"
            onClick=${() => setStepIdx((i) => Math.min(R_STEPS.length - 1, i + 1))}
            disabled=${stepIdx >= R_STEPS.length - 1}
          >
            Next
          </button>
          <button className="btn btn-ghost btn-sm" onClick=${replay}>Replay</button>
        </div>
      </div>

      <div className="replay-stage">
        <svg
          viewBox="0 0 760 400"
          role="img"
          aria-label="Investigation: one alert fans out to four agents and returns as a single contained finding"
        >
          <defs>
            <filter id="glowBlue" x="-20%" y="-20%" width="140%" height="140%">
              <feGaussianBlur stdDeviation="3" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>
          ${Object.entries(R_EDGES).map(([k, d]) => {
            const on = onEdges.has(k);
            return html`
              <path
                key=${k}
                className=${`re ${on ? 'on' : ''}`}
                d=${d}
                pathLength="1"
              />
            `;
          })}
          ${R_NODES.map((n) => {
            const cls = [
              'rn',
              onNodes.has(n.id) ? 'on' : '',
              hotNode === n.id ? 'hot' : '',
              safeNode === n.id ? 'safe' : '',
            ]
              .filter(Boolean)
              .join(' ');
            const tx = n.c ? n.x + n.w / 2 : n.x + 12;
            const anchor = n.c ? 'middle' : undefined;
            return html`
              <g key=${n.id} className=${cls}>
                <rect x=${n.x} y=${n.y} width=${n.w} height="56" rx="10" />
                <text className="t1" x=${tx} y=${n.y + 24} fontSize="13" fontWeight="600" textAnchor=${anchor}>
                  ${n.t}
                </text>
                <text className="t2" x=${tx} y=${n.y + 40} fontSize="11.5" textAnchor=${anchor}>
                  ${n.s}
                </text>
              </g>
            `;
          })}
        </svg>
      </div>

      <ol className="replay-log" ref=${logRef} aria-live="polite">
        ${activeSteps.map(
          (s, idx) => html`
            <li key=${idx} className=${idx === stepIdx ? 'current' : ''} onClick=${() => { setPlaying(false); setStepIdx(idx); }}>
              <b>${s.who}</b>
              ${s.text}
            </li>
          `
        )}
      </ol>
    </div>
  `;
}
