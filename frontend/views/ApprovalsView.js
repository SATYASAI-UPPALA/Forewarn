import { html } from '../lib/html.js';
import { cap, lt, words } from '../lib/format.js';
import { EmptyState, Panel } from '../components/Common.js';

export function ApprovalsView({ isLive, liveData, demoState, onDecideApproval, onUndoAction, onOpenCase }) {
  if (isLive) {
    if (!liveData) return html`<${Panel}><${EmptyState} text="Waiting for backend telemetry..." /></${Panel}>`;
    const d = liveData;
    // a live disable can be undone until a later enable of the same account has succeeded
    const canUndo = (a) => a.action === 'disable_account' && a.mode === 'live' &&
      !d.actions.some((b) => b.action === 'enable_account' && b.target === a.target && b.result === 'done' && b.ts > a.ts);
    const pend = d.approvals.filter((a) => a.status === 'pending');
    const past = d.approvals.filter((a) => a.status !== 'pending');

    return html`
      <div>
        <${Panel} title="Waiting for you" sub=${`${pend.length} pending`}>
          ${pend.length
            ? pend.map(
                (a) => html`
                  <div key=${a.id} className="approval">
                    <div>
                      <h3>${words(cap(a.action))} on ${a.target}</h3>
                      <p>
                        ${a.reason}{' '}
                        ${a.case_id
                          ? html`Case <a href="#console" onClick=${(e) => { e.preventDefault(); onOpenCase(a.case_id); }}>${a.case_id}</a>.`
                          : 'Raised by a proactive agent.'}{' '}
                        Asked ${lt(a.ts)}.
                      </p>
                    </div>
                    <div className="acts">
                      <button className="btn btn-sm" onClick=${() => onDecideApproval(a.id, true)}>Approve</button>
                      <button className="btn btn-ghost btn-sm" onClick=${() => onDecideApproval(a.id, false)}>Decline</button>
                    </div>
                  </div>
                `
              )
            : html`<${EmptyState} text="Nothing is waiting. A request appears here when the policy engine will not allow an action without a person." />`}
        </${Panel}>

        <div className="g">
          <${Panel} className="c12" title="Action log" sub="Every action, who allowed it and what happened">
            ${d.actions.length
              ? html`
                  <div className="logwrap">
                    <table className="logs">
                      <thead><tr><th>Time</th><th>Action</th><th>Target</th><th>Allowed by</th><th>Result</th><th>Case</th></tr></thead>
                      <tbody>
                        ${d.actions.map(
                          (a) => html`
                            <tr key=${a.id}>
                              <td className="num">${lt(a.ts)}</td>
                              <td>${words(cap(a.action))}</td>
                              <td>${a.target}</td>
                              <td><small>${a.allowed_by}</small></td>
                              <td>
                                <span className=${a.result === 'failed' ? 'warn' : a.mode === 'dry-run' ? '' : 'ok'}>
                                  ${a.mode === 'dry-run' ? 'Dry run, nothing changed' : words(cap(a.result))}
                                </span>
                                ${a.mode !== 'dry-run' && a.detail ? html`<div><small>${a.detail}</small></div>` : ''}
                                ${canUndo(a) && onUndoAction
                                  ? html`<button className="btn btn-ghost btn-sm" style=${{ marginTop: '6px' }} onClick=${() => onUndoAction(a.id, a.target)}>Undo: re-enable account</button>`
                                  : ''}
                              </td>
                              <td className="num">
                                ${a.case_id ? html`<a href="#console" onClick=${(e) => { e.preventDefault(); onOpenCase(a.case_id); }}>${a.case_id}</a>` : ''}
                              </td>
                            </tr>
                          `
                        )}
                      </tbody>
                    </table>
                  </div>
                `
              : html`<${EmptyState} text="No action has been taken yet." />`}
          </${Panel}>
        </div>

        <div className="g">
          <${Panel} className="c12" title="Past decisions" sub=${String(past.length)}>
            ${past.length
              ? html`
                  <div className="logwrap">
                    <table className="logs">
                      <thead><tr><th>Request</th><th>Action</th><th>Target</th><th>Decision</th><th>Decided by</th><th>Case</th></tr></thead>
                      <tbody>
                        ${past.map(
                          (a) => html`
                            <tr key=${a.id}>
                              <td className="num">${a.id}</td>
                              <td>${words(cap(a.action))}</td>
                              <td>${a.target}</td>
                              <td><span className=${a.status === 'approved' ? 'ok' : 'warn'}>${words(cap(a.status))}</span></td>
                              <td><small>${a.decided_by || 'Nobody: case closed first'}${a.decided_ts ? `, ${lt(a.decided_ts)}` : ''}</small></td>
                              <td className="num">
                                ${a.case_id ? html`<a href="#console" onClick=${(e) => { e.preventDefault(); onOpenCase(a.case_id); }}>${a.case_id}</a>` : ''}
                              </td>
                            </tr>
                          `
                        )}
                      </tbody>
                    </table>
                  </div>
                `
              : html`<${EmptyState} text="No decisions yet." />`}
          </${Panel}>
        </div>
      </div>
    `;
  }

  // Demo mode
  const S = demoState;
  return html`
    <div>
      <${Panel} title="Waiting for you" sub=${`${S.approvals.length} pending`}>
        ${S.approvals.length
          ? S.approvals.map(
              (a) => html`
                <div key=${a.id} className="approval">
                  <div>
                    <h3>${a.title}</h3>
                    <p>${a.why} Requested by the ${a.by}.</p>
                  </div>
                  <div className="acts">
                    <button className="btn btn-sm" onClick=${() => onDecideApproval(a.id, true)}>Approve</button>
                    <button className="btn btn-ghost btn-sm" onClick=${() => onDecideApproval(a.id, false)}>Decline</button>
                  </div>
                </div>
              `
            )
          : html`<${EmptyState} text="Nothing is waiting. New requests appear here when an agent proposes a production change." />`}
      </${Panel}>

      <div className="g">
        <${Panel} className="c12" title="Action log" sub="Every change, who allowed it and whether it held">
          <table>
            <thead><tr><th>Action</th><th>Allowed by</th><th>Result</th></tr></thead>
            <tbody>
              ${S.audit.map(
                (a, idx) => html`
                  <tr key=${idx}>
                    <td>${a.what}</td>
                    <td><small>${a.how}</small></td>
                    <td><span className=${a.result === 'Verified' ? 'ok' : 'warn'}>${a.result}</span></td>
                  </tr>
                `
              )}
            </tbody>
          </table>
        </${Panel}>
      </div>
    </div>
  `;
}
