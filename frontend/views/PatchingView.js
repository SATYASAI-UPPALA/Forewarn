import { html } from '../lib/html.js';
import { PIPE_C, RANK } from '../data/demoData.js';
import { cap, lt, words } from '../lib/format.js';
import { EmptyState, KpiCard, Panel, SeverityPill } from '../components/Common.js';
import { PipelineSteps } from '../components/InspectorDrawer.js';

export function PatchingView({ isLive, liveData, demoState, onDecideApproval }) {
  if (isLive) {
    if (!liveData) return html`<${Panel}><${EmptyState} text="Waiting for backend telemetry..." /></${Panel}>`;
    const d = liveData;
    const WEAK = ['vulnerability', 'vulnerability-review', 'exposure', 'zero-day-watch'];
    const weak = d.findings.filter((f) => WEAK.includes(f.kind));
    const pend = d.approvals.filter((a) => a.status === 'pending' && a.action === 'apply_patch');
    const done = d.actions.filter((a) => a.action === 'apply_patch');

    return html`
      <div>
        <div className="kpis" style=${{ marginBottom: '16px' }}>
          <${KpiCard} label="Weaknesses found" value=${weak.length} foot=${`${weak.filter((f) => f.severity === 'critical').length} rated critical after validation`} />
          <${KpiCard} label="Patches waiting approval" value=${pend.length} tone=${pend.length ? 'tone-orange' : ''} foot="A patch always needs a person" />
          <${KpiCard} label="Patches approved" value=${done.length} foot=${`${done.filter((a) => a.mode === 'dry-run').length} were dry runs`} />
        </div>

        ${pend.length
          ? html`
              <div className="g">
                <${Panel} className="c12" title="Waiting for you" sub=${`${pend.length} patch plans`}>
                  ${pend.map(
                    (a) => html`
                      <div key=${a.id} className="approval">
                        <div>
                          <h3>${words(cap(a.action))} on ${a.target}</h3>
                          <p>${a.reason} Asked ${lt(a.ts)}.</p>
                        </div>
                        <div className="acts">
                          <button className="btn btn-sm" onClick=${() => onDecideApproval(a.id, true)}>Approve</button>
                          <button className="btn btn-ghost btn-sm" onClick=${() => onDecideApproval(a.id, false)}>Decline</button>
                        </div>
                      </div>
                    `
                  )}
                </${Panel}>
              </div>
            `
          : null}

        <div className="g">
          <${Panel} className="c12" title="Weaknesses and patch plans" sub="Each row carries the validation result, the fix and the rollback">
            ${weak.length
              ? html`
                  <div className="logwrap">
                    <table className="logs inc">
                      <thead><tr><th>ID</th><th>Raised</th><th>Severity</th><th>Finding</th><th>Kind</th><th>Raised by</th></tr></thead>
                      <tbody>
                        ${weak.map(
                          (f) => html`
                            <tr key=${f.id}>
                              <td className="num">${f.id}</td>
                              <td className="num">${lt(f.ts)}</td>
                              <td><${SeverityPill} severity=${f.severity} /></td>
                              <td>${f.title}<small>${f.detail}</small></td>
                              <td>${words(cap(f.kind))}</td>
                              <td><small>${f.agent}</small></td>
                            </tr>
                          `
                        )}
                      </tbody>
                    </table>
                  </div>
                `
              : html`<${EmptyState} text="No weaknesses found. Add inventory in Cloud & logs, or connect a cloud account, to give the Vulnerability and Exposure Agent something to check." />`}
          </${Panel}>
        </div>

        <div className="g">
          <${Panel} className="c12" title="Patch actions">
            ${done.length
              ? html`
                  <div className="logwrap">
                    <table className="logs">
                      <thead><tr><th>Time</th><th>Action</th><th>Target</th><th>Allowed by</th><th>Result</th></tr></thead>
                      <tbody>
                        ${done.map(
                          (a) => html`
                            <tr key=${a.id}>
                              <td className="num">${lt(a.ts)}</td>
                              <td>${words(cap(a.action))}</td>
                              <td>${a.target}</td>
                              <td><small>${a.allowed_by}</small></td>
                              <td><span className=${a.result === 'failed' ? 'warn' : a.mode === 'dry-run' ? '' : 'ok'}>${a.mode === 'dry-run' ? 'Dry run' : words(cap(a.result))}</span></td>
                            </tr>
                          `
                        )}
                      </tbody>
                    </table>
                  </div>
                `
              : html`<${EmptyState} text="No patch has been approved yet." />`}
          </${Panel}>
        </div>
      </div>
    `;
  }

  // Demo mode
  const arch = [
    ['Signal', 'Scanners, baselines, decoys, threat intelligence', 'Something needs fixing'],
    ['Rank', 'Risk and Correlation Agent', 'KEV, EPSS, exposure and asset criticality set the order'],
    ['Plan', 'Remediation Agent', 'Picks the fix route and writes the rollback'],
    ['Test', 'Staging environment', 'Fix applied to a copy; health checks run'],
    ['Approve', 'Policy engine and a named person', 'Reversible fixes are pre-approved; production needs a person'],
    ['Deploy', 'MCP tool gateway', 'Scoped credentials call the cloud or code tool'],
    ['Verify', 'Verification Agent', 'Fresh scan; close the finding or roll back'],
    ['Learn', 'Knowledge and Learning Agent', 'Outcome stored; playbook and rules updated'],
  ];
  const routes = [
    ['Known CVE with a vendor patch', 'Vendor patch', 'AWS Systems Manager Patch Manager, Azure Update Manager', 'Named approver for production'],
    ['Vulnerable dependency', 'Version upgrade', 'GitHub pull request and CI', 'Code review'],
    ['Misconfiguration or public exposure', 'Configuration change', 'Cloud API through the MCP gateway', 'Named approver for production'],
    ['Identity risk', 'Credential reset, role removal', 'Entra ID, AWS IAM', 'Reset is pre-approved; role removal needs a person'],
    ['Unknown flaw with no patch', 'Virtual patch, isolate, rebuild', 'WAF, security groups, image pipeline', 'Containment is pre-approved; rebuild needs a person'],
  ];

  const list = [...demoState.findings].sort((a, b) => RANK[a.state] - RANK[b.state] || b.id.localeCompare(a.id));
  const active = list.filter((f) => f.state !== 'resolved').length;

  return html`
    <div>
      <${Panel} title="Patching architecture" sub="The same eight stages for every finding">
        <div className="pipe">
          ${arch.map(
            (a, k) => html`
              <div key=${a[0]} style=${{ '--c': PIPE_C[k] }}>
                <b>${a[0]}</b>
                <span>${a[1]}</span>
                <small>${a[2]}</small>
              </div>
            `
          )}
        </div>
        <p style=${{ color: 'var(--muted)', fontSize: '13px', marginTop: '14px' }}>
          A failed verification sends the fix back to Plan and runs the rollback. Agents never deploy directly: every change goes through the policy engine and the tool gateway.
        </p>
      </${Panel}>

      <div className="g">
        <${Panel} className="c12" title="Fix routes" sub="The route depends on what kind of weakness it is">
          <table>
            <thead><tr><th>Finding type</th><th>Fix</th><th>Deployed with</th><th>Approval</th></tr></thead>
            <tbody>
              ${routes.map(
                (r) => html`
                  <tr key=${r[0]}>
                    <td>${r[0]}</td>
                    <td>${r[1]}</td>
                    <td><small>${r[2]}</small></td>
                    <td><small>${r[3]}</small></td>
                  </tr>
                `
              )}
            </tbody>
          </table>
        </${Panel}>
      </div>

      <div className="g">
        <${Panel} className="c12" title="Patch pipeline per incident" sub=${`${active} in progress, ${list.length - active} closed`}>
          ${list.map((f) => html`<${PipelineSteps} key=${f.id} finding=${f} demoState=${demoState} full=${true} />`)}
        </${Panel}>
      </div>
    </div>
  `;
}
