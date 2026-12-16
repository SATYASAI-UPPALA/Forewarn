import { html, useState } from '../lib/html.js';
import { CLOUD_LOG_PRESETS, INITIAL_OB_ACCOUNTS, OB_PERM, OB_SRC } from '../data/demoData.js';
import { lt } from '../lib/format.js';
import { EmptyState, Panel } from '../components/Common.js';

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function OnboardingView({
  isLive,
  liveData,
  liveUrl,
  onSyncConnectors,
  onIngestLogs,
  onAddDecoy,
  onAddInventory,
  onAddChangeWindow,
  tenant,
  onToast,
}) {
  // Live workbench state
  const [fwdTab, setFwdTab] = useState('vector');
  const [rawLogs, setRawLogs] = useState(JSON.stringify(CLOUD_LOG_PRESETS[0].payload, null, 2));
  const [ingesting, setIngesting] = useState(false);
  const [ingestResult, setIngestResult] = useState(null);
  const [decoyName, setDecoyName] = useState('');
  const [invAsset, setInvAsset] = useState('');
  const [invProduct, setInvProduct] = useState('');
  const [invCve, setInvCve] = useState('');
  const [invPublic, setInvPublic] = useState(true);
  const [cwTarget, setCwTarget] = useState('');
  const [cwRef, setCwRef] = useState('');

  // Demo onboarding wizard state
  const [prov, setProv] = useState('aws');
  const [step, setStep] = useState(1);
  const [err, setErr] = useState('');
  const [extId] = useState(() => 'fw-' + Array.from({ length: 4 }, () => Math.floor(Math.random() * 65536).toString(16).padStart(4, '0')).join(''));
  const [form, setForm] = useState({
    aws: { id: '', tenant: '', name: '', env: 'Production', scope: 'single', resp: false, src: OB_SRC.aws.filter((s) => s[2]).map((s) => s[0]) },
    azure: { id: '', tenant: '', name: '', env: 'Production', scope: 'single', resp: false, src: OB_SRC.azure.filter((s) => s[2]).map((s) => s[0]) },
  });
  const [accounts, setAccounts] = useState(INITIAL_OB_ACCOUNTS);
  const [checks, setChecks] = useState([]);
  const [checkAt, setCheckAt] = useState(0);
  const [done, setDone] = useState(false);

  if (isLive) {
    if (!liveData) return html`<${Panel}><${EmptyState} text="Waiting for backend telemetry..." /></${Panel}>`;
    const cfg = liveData.config || {};
    const connectors = (liveData.health && liveData.health.connectors) || [];
    const ingestSources = (liveData.health && liveData.health.ingest_sources) || [];

    const fwdSnippets = {
      vector: {
        label: 'Vector (Multi-cloud & K8s)',
        file: 'forwarders/vector/vector.yaml',
        why: 'Pre-filters noisy read-only events at the edge, batches up to 100 events, and disk-buffers retries.',
        code: `# Run with:\nFOREWARN_URL="${liveUrl}/api/logs/ingest" vector --config forwarders/vector/vector.yaml`,
      },
      aws: {
        label: 'AWS EventBridge + Lambda',
        file: 'forwarders/aws-lambda/forwarder.py',
        why: 'Pushes GuardDuty, Security Hub, and high-signal CloudTrail events in real time without polling throttling.',
        code: `# Deploy forwarders/aws-lambda/forwarder.py with EventBridge pattern:\n# forwarders/aws-lambda/eventbridge-pattern.json\nFOREWARN_URL=${liveUrl}/api/logs/ingest`,
      },
      azure: {
        label: 'Azure Event Hubs + Function',
        file: 'forwarders/azure-function/function_app.py',
        why: 'Streams Entra ID risky sign-ins, Azure Activity Logs, and Defender alerts with edge filtering.',
        code: `# Configure Azure Function App Settings:\nEVENTHUB_NAME=forewarn-logs\nFOREWARN_URL=${liveUrl}/api/logs/ingest`,
      },
      fluentbit: {
        label: 'Fluent Bit (Host & K8s)',
        file: 'forwarders/fluent-bit/fluent-bit.conf',
        why: 'Lightweight daemon tailing Falco/security NDJSON logs straight into Forewarn.',
        code: `# Run with:\nfluent-bit -c forwarders/fluent-bit/fluent-bit.conf`,
      },
      falco: {
        label: 'Falcosidekick (Runtime)',
        file: 'forwarders/README.md',
        why: 'Real-time Kubernetes & Linux container runtime alerts pushed via webhook.',
        code: `webhook:\n  address: "${liveUrl}/api/logs/ingest"`,
      },
    };
    const curFwd = fwdSnippets[fwdTab] || fwdSnippets.vector;

    const submitLogs = async () => {
      setIngesting(true);
      setIngestResult(null);
      try {
        const res = await onIngestLogs(rawLogs);
        setIngestResult(res);
      } finally {
        setIngesting(false);
      }
    };

    return html`
      <div>
        <div className="g">
          <${Panel}
            className="c7"
            title="Push pipelines & log forwarders (recommended)"
            sub="Edge-filtered real-time ingestion into POST /api/logs/ingest with automatic deduplication"
          >
            <div className="filters" role="tablist" aria-label="Forwarder pipelines">
              ${Object.entries(fwdSnippets).map(
                ([k, v]) => html`
                  <button key=${k} aria-pressed=${fwdTab === k} onClick=${() => setFwdTab(k)}>
                    ${v.label}
                  </button>
                `
              )}
            </div>
            <p className="note">${curFwd.why} Config: <code>${curFwd.file}</code></p>
            <div className="codehead">
              <b>Quick start</b>
              <button
                className="btn btn-ghost btn-sm"
                onClick=${() => navigator.clipboard && navigator.clipboard.writeText(curFwd.code).then(() => onToast('Copied'))}
              >
                Copy
              </button>
            </div>
            <pre className="code">${curFwd.code}</pre>
            <h3 className="dh">Live push sources seen</h3>
            ${ingestSources.length
              ? html`
                  <ul className="rowlist">
                    ${ingestSources.map(
                      (s) => html`
                        <li key=${s.source}>
                          <span>
                            <b>${s.source}</b>
                            <small>Format: <code>${s.format}</code> · Last event ${lt(s.last_ts)}</small>
                          </span>
                          <span className="ok num">${s.count} ingested</span>
                        </li>
                      `
                    )}
                  </ul>
                `
              : html`<p className="note" style=${{ marginTop: '8px' }}>No push events received since server start. Test below or point a forwarder at <code>${liveUrl}/api/logs/ingest</code>.</p>`}
          </${Panel}>

          <${Panel}
            className="c5"
            title="Cloud pull connectors"
            sub="For posture checks, exposures & case lookups"
            end=${html`<button className="btn btn-sm" onClick=${onSyncConnectors}>Poll now</button>`}
          >
            <ul className="rowlist">
              ${connectors.map(
                (c) => html`
                  <li key=${c.name}>
                    <span>
                      <b>${c.name}</b>
                      <small>${c.detail}${c.last_poll ? ` · Polled ${lt(c.last_poll)} (${c.last_count})` : ''}</small>
                    </span>
                    <span className=${c.connected ? 'ok' : 'warn'}>${c.connected ? 'Connected' : 'Not connected'}</span>
                  </li>
                `
              )}
            </ul>
            <p className="note" style=${{ marginTop: '12px' }}>
              Credentials stay on the backend host (AWS <code>boto3</code> role chain or Azure <code>DefaultAzureCredential</code>).
            </p>
          </${Panel}>
        </div>

        <div className="g">
          <${Panel}
            className="c12"
            title="Cloud log normalizer & live ingestion studio"
            sub="Stream AWS CloudTrail, GuardDuty, Azure Defender/Entra, GCP Audit, GitHub Audit, Falco, or NDJSON directly into the SOC"
          >
            <div className="preset-chips">
              ${CLOUD_LOG_PRESETS.map(
                (p) => html`
                  <button
                    key=${p.id}
                    className="btn btn-ghost btn-sm"
                    onClick=${() => { setRawLogs(JSON.stringify(p.payload, null, 2)); setIngestResult(null); }}
                    title=${p.desc}
                  >
                    ${p.label}
                  </button>
                `
              )}
            </div>
            <textarea
              className="code-input"
              rows="11"
              value=${rawLogs}
              onInput=${(e) => setRawLogs(e.target.value)}
              spellCheck="false"
            />
            <div className="ob-foot" style=${{ justifyContent: 'space-between', alignItems: 'center' }}>
              <span className="note">
                Webhook endpoint: <code>POST ${liveUrl}/api/logs/ingest</code> (or <code>/api/alerts</code>)
              </span>
              <button className="btn" onClick=${submitLogs} disabled=${ingesting}>
                ${ingesting ? 'Normalizing & dispatching...' : 'Normalize & ingest logs'}
              </button>
            </div>
            ${ingestResult
              ? html`
                  <div className="ob-done">
                    <b>Ingested ${ingestResult.normalized_count} event(s)</b> · Formats detected: ${(ingestResult.formats || []).join(', ')} · IDs: ${(ingestResult.accepted || []).join(', ')}
                  </div>
                `
              : null}
          </${Panel}>
        </div>

        <div className="g">
          <${Panel} className="c4" title="Register decoy" sub="Any alert mentioning a decoy is treated as hostile">
            <div className="flds" style=${{ gridTemplateColumns: '1fr' }}>
              <label className="fld">
                <span>Decoy credential, host, or bucket name</span>
                <input value=${decoyName} onInput=${(e) => setDecoyName(e.target.value)} placeholder="svc-backup-admin-decoy" />
              </label>
            </div>
            <div className="ob-foot" style=${{ justifyContent: 'flex-start' }}>
              <button
                className="btn btn-sm"
                onClick=${async () => {
                  if (!decoyName.trim()) return;
                  await onAddDecoy(decoyName.trim());
                  setDecoyName('');
                }}
              >
                Add decoy
              </button>
            </div>
            <ul className="rowlist" style=${{ marginTop: '12px' }}>
              ${(cfg.decoys || []).length
                ? cfg.decoys.map((d) => html`<li key=${d}><span><code>${d}</code></span><span className="ok">Watched</span></li>`)
                : html`<li className="note">No decoys registered yet.</li>`}
            </ul>
          </${Panel}>

          <${Panel} className="c4" title="Register software inventory" sub="Checked against CISA KEV & EPSS">
            <div className="flds" style=${{ gridTemplateColumns: '1fr' }}>
              <label className="fld">
                <span>Asset name</span>
                <input value=${invAsset} onInput=${(e) => setInvAsset(e.target.value)} placeholder="web-prod-01" />
              </label>
              <label className="fld">
                <span>Product</span>
                <input value=${invProduct} onInput=${(e) => setInvProduct(e.target.value)} placeholder="Log4j2" />
              </label>
              <label className="fld">
                <span>CVE (optional)</span>
                <input value=${invCve} onInput=${(e) => setInvCve(e.target.value)} placeholder="CVE-2021-44228" />
              </label>
              <label className="chk" style=${{ border: 0 }}>
                <input type="checkbox" checked=${invPublic} onChange=${(e) => setInvPublic(e.target.checked)} />
                <span>Internet-facing asset</span>
              </label>
            </div>
            <div className="ob-foot" style=${{ justifyContent: 'flex-start' }}>
              <button
                className="btn btn-sm"
                onClick=${async () => {
                  if (!invAsset.trim()) return;
                  await onAddInventory({
                    asset: invAsset.trim(),
                    product: invProduct.trim(),
                    cves: invCve.trim() ? [invCve.trim()] : [],
                    internet_facing: invPublic,
                  });
                  setInvAsset('');
                  setInvProduct('');
                  setInvCve('');
                }}
              >
                Add & scan inventory
              </button>
            </div>
          </${Panel}>

          <${Panel} className="c4" title="Add change window" sub="Infra alerts inside a window are marked expected">
            <div className="flds" style=${{ gridTemplateColumns: '1fr' }}>
              <label className="fld">
                <span>Target host or *</span>
                <input value=${cwTarget} onInput=${(e) => setCwTarget(e.target.value)} placeholder="db-prod-01" />
              </label>
              <label className="fld">
                <span>Change reference</span>
                <input value=${cwRef} onInput=${(e) => setCwRef(e.target.value)} placeholder="CHG-2041" />
              </label>
            </div>
            <div className="ob-foot" style=${{ justifyContent: 'flex-start' }}>
              <button
                className="btn btn-sm"
                onClick=${async () => {
                  if (!cwTarget.trim()) return;
                  const now = Math.floor(Date.now() / 1000);
                  await onAddChangeWindow({ target: cwTarget.trim(), start: now - 300, end: now + 7200, ref: cwRef.trim() || 'CHG-CONSOLE' });
                  setCwTarget('');
                  setCwRef('');
                }}
              >
                Open 2h change window
              </button>
            </div>
            <ul className="rowlist" style=${{ marginTop: '12px' }}>
              ${(cfg.change_windows || []).length
                ? cfg.change_windows.map((w, i) => html`<li key=${i}><span>${w.target}<small>${w.ref || 'Window'}</small></span><span className="ok">Active</span></li>`)
                : html`<li className="note">No active change windows.</li>`}
            </ul>
          </${Panel}>
        </div>
      </div>
    `;
  }

  // Demo onboarding wizard
  const f = form[prov];
  const aws = prov === 'aws';
  const perm = OB_PERM[prov];
  const obId = () => (aws ? f.id.replace(/[\s-]/g, '') : (f.scope === 'tenant' ? f.tenant : f.id).trim().toLowerCase());
  const updateField = (key, val) => setForm((prev) => ({ ...prev, [prov]: { ...prev[prov], [key]: val } }));

  const obCommand = () => {
    if (aws) {
      return f.scope === 'org'
        ? `aws cloudformation create-stack-set \\\n  --stack-set-name forewarn-access \\\n  --template-body file://forewarn-access.yaml \\\n  --permission-model SERVICE_MANAGED \\\n  --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false \\\n  --capabilities CAPABILITY_NAMED_IAM \\\n  --parameters ParameterKey=ExternalId,ParameterValue=${extId} \\\n               ParameterKey=EnableResponseRole,ParameterValue=${f.resp}`
        : `aws cloudformation deploy \\\n  --stack-name forewarn-access \\\n  --template-file forewarn-access.yaml \\\n  --capabilities CAPABILITY_NAMED_IAM \\\n  --parameter-overrides ExternalId=${extId} EnableResponseRole=${f.resp}`;
    }
    const scope = f.scope === 'tenant' ? `/providers/Microsoft.Management/managementGroups/${f.tenant.trim()}` : `/subscriptions/${f.id.trim()}`;
    const app = '<Forewarn application ID>';
    return [`az login --tenant ${f.tenant.trim()}`, `az ad sp create --id ${app}`]
      .concat(['Reader', 'Security Reader', 'Log Analytics Reader'].concat(f.resp ? ['Forewarn Response (custom)'] : []).map((r) => `az role assignment create --assignee ${app} \\\n  --role "${r}" --scope ${scope}`))
      .join('\n');
  };

  const nextStep = () => {
    setErr('');
    if (step === 1) {
      if (aws && !/^\d{12}$/.test(obId())) return setErr('Enter the 12-digit AWS account ID, for example 123456789012.');
      if (!aws && !GUID.test(f.tenant.trim())) return setErr('Enter the tenant ID in the form 00000000-0000-0000-0000-000000000000.');
      if (!aws && f.scope === 'single' && !GUID.test(f.id.trim())) return setErr('Enter the subscription ID in the form 00000000-0000-0000-0000-000000000000.');
      if (!f.name.trim()) return setErr('Give it a name your team will recognise, for example Payments production.');
      if (accounts.some((a) => a.prov === prov && a.id === obId())) return setErr('This one is already connected. Check the list below.');
    }
    if (step === 3 && !f.src.length) return setErr('Choose at least one log source.');
    const nxt = step + 1;
    setStep(nxt);
    if (nxt === 4) {
      const assets = 40 + ([...obId()].reduce((n, c) => n + c.charCodeAt(0), 0) % 380);
      const list = [
        [aws ? 'Assume the Forewarn role with the external ID' : 'Sign in as the Forewarn application', aws ? 'Role assumed' : 'Signed in'],
        ['Confirm the access is ' + (f.resp ? 'read-only plus the listed response actions' : 'read-only'), 'No other permissions found'],
        ...f.src.map((s) => ['Receive ' + s, 'Events are arriving']),
        ['Discover resources', `${assets} resources found`],
        ['Start behaviour baselines', 'Learning started'],
      ];
      setChecks(list);
      setCheckAt(0);
      setDone(false);
      let idx = 0;
      const runTick = () => {
        setTimeout(() => {
          idx += 1;
          setCheckAt(idx);
          if (idx >= list.length) {
            setDone(true);
            setAccounts((prev) => [{ prov, name: f.name.trim(), id: obId(), env: f.env, sources: f.src.length, assets, resp: f.resp, since: 'Today', tn: tenant }, ...prev]);
            onToast('Connected');
          } else {
            runTick();
          }
        }, 650);
      };
      runTick();
    }
  };

  const resetWizard = () => {
    setStep(1);
    setErr('');
    setDone(false);
    setChecks([]);
    setForm((prev) => ({
      ...prev,
      [prov]: { id: '', tenant: '', name: '', env: 'Production', scope: 'single', resp: false, src: OB_SRC[prov].filter((s) => s[2]).map((s) => s[0]) },
    }));
  };

  const acctList = accounts.filter((a) => a.tn === tenant);

  return html`
    <div>
      <${Panel} title="Connect a cloud account" sub="Cross-account IAM role or Entra ID app registration (simulated wizard)">
        <ol className="ob-steps">
          ${['Account', 'Access', 'Log sources', 'Verify'].map(
            (s, i) => html`
              <li key=${s} className=${i + 1 < step || (step === 4 && done) ? 'done' : i + 1 === step ? 'on' : ''}>
                <b>Step ${i + 1}</b>
                ${s}
              </li>
            `
          )}
        </ol>

        ${step === 1
          ? html`
              <div>
                <div className="prov" role="group" aria-label="Cloud provider">
                  <button aria-pressed=${aws} style=${{ '--c': 'var(--s-anomaly)' }} onClick=${() => { setProv('aws'); setErr(''); }}>
                    <b>Amazon Web Services</b>
                    <small>One account, or every account in an organisation</small>
                  </button>
                  <button aria-pressed=${!aws} style=${{ '--c': 'var(--blue)' }} onClick=${() => { setProv('azure'); setErr(''); }}>
                    <b>Microsoft Azure</b>
                    <small>One subscription, or every subscription in a tenant</small>
                  </button>
                </div>
                <div className="flds">
                  <label className="fld">
                    <span>What to connect</span>
                    <select value=${f.scope} onChange=${(e) => updateField('scope', e.target.value)}>
                      <option value="single">${aws ? 'One account' : 'One subscription'}</option>
                      <option value=${aws ? 'org' : 'tenant'}>${aws ? 'Whole organisation' : 'Whole tenant'}</option>
                    </select>
                  </label>
                  ${aws
                    ? html`
                        <label className="fld">
                          <span>${f.scope === 'org' ? 'Management account ID' : 'Account ID'}</span>
                          <input value=${f.id} onInput=${(e) => updateField('id', e.target.value)} placeholder="123456789012" />
                          <small>12 digits. Find it under the account menu in AWS.</small>
                        </label>
                      `
                    : html`
                        <label className="fld">
                          <span>Tenant ID</span>
                          <input value=${f.tenant} onInput=${(e) => updateField('tenant', e.target.value)} placeholder="00000000-0000-0000-0000-000000000000" />
                        </label>
                      `}
                  ${!aws && f.scope === 'single'
                    ? html`
                        <label className="fld">
                          <span>Subscription ID</span>
                          <input value=${f.id} onInput=${(e) => updateField('id', e.target.value)} placeholder="00000000-0000-0000-0000-000000000000" />
                        </label>
                      `
                    : null}
                  <label className="fld">
                    <span>Name</span>
                    <input value=${f.name} onInput=${(e) => updateField('name', e.target.value)} placeholder="Payments production" />
                  </label>
                  <label className="fld">
                    <span>Environment</span>
                    <select value=${f.env} onChange=${(e) => updateField('env', e.target.value)}>
                      <option value="Production">Production</option>
                      <option value="Test">Test</option>
                      <option value="Development">Development</option>
                    </select>
                  </label>
                </div>
              </div>
            `
          : null}

        ${step === 2
          ? html`
              <div>
                <p className="ob-lead">
                  Forewarn never asks for a password or an access key. ${aws ? 'You create an IAM role with an external ID.' : 'You grant read roles to the Forewarn app.'}
                </p>
                <table>
                  <thead><tr><th>${aws ? 'Policy' : 'Role'}</th><th>What it allows</th></tr></thead>
                  <tbody>
                    ${perm.read.map((r) => html`<tr key=${r[0]}><td>${r[0]}</td><td><small>${r[1]}</small></td></tr>`)}
                  </tbody>
                </table>
                <div className="switch" style=${{ marginTop: '16px' }}>
                  <button role="switch" aria-checked=${f.resp} onClick=${() => updateField('resp', !f.resp)}></button>
                  <span>
                    <b>Allow scoped response actions</b>
                    <small>${f.resp ? perm.resp.join('; ') + '.' : 'Off: Forewarn raises findings and asks a person to act.'}</small>
                  </span>
                </div>
                <div className="codehead">
                  <b>${aws ? 'Deploy with the AWS CLI' : 'Grant access with the Azure CLI'}</b>
                  <button
                    className="btn btn-ghost btn-sm"
                    onClick=${() => navigator.clipboard && navigator.clipboard.writeText(obCommand()).then(() => onToast('Copied'))}
                  >
                    Copy command
                  </button>
                </div>
                <pre className="code">${obCommand()}</pre>
              </div>
            `
          : null}

        ${step === 3
          ? html`
              <div>
                <p className="ob-lead">Choose which telemetry streams Forewarn reads. You can change this later.</p>
                ${OB_SRC[prov].map(
                  (s) => html`
                    <label key=${s[0]} className="chk">
                      <input
                        type="checkbox"
                        checked=${f.src.includes(s[0])}
                        onChange=${(e) =>
                          updateField('src', e.target.checked ? f.src.concat(s[0]) : f.src.filter((x) => x !== s[0]))}
                      />
                      <span>${s[0]}<small>${s[1]}</small></span>
                    </label>
                  `
                )}
              </div>
            `
          : null}

        ${step === 4
          ? html`
              <div>
                <ul className="rowlist">
                  ${checks.map(
                    (c, idx) => html`
                      <li key=${c[0]}>
                        <span>${c[0]}</span>
                        <span className=${idx < checkAt ? 'ok' : ''}>${idx < checkAt ? c[1] : idx === checkAt ? 'Checking...' : 'Waiting'}</span>
                      </li>
                    `
                  )}
                </ul>
                ${done
                  ? html`<div className="ob-done"><b>Connected.</b> ${f.name.trim()} is now monitored.</div>`
                  : null}
              </div>
            `
          : null}

        ${err ? html`<p className="ob-err">${err}</p>` : null}

        <div className="ob-foot">
          ${step > 1 && !(step === 4 && done) ? html`<button className="btn btn-ghost" onClick=${() => setStep(step === 4 ? 3 : step - 1)}>Back</button>` : null}
          ${step < 4 ? html`<button className="btn" onClick=${nextStep}>${step === 3 ? 'Verify connection' : 'Continue'}</button>` : null}
          ${step === 4 && done ? html`<button className="btn" onClick=${resetWizard}>Connect another account</button>` : null}
        </div>
      </${Panel}>

      <div className="g">
        <${Panel} className="c12" title="Connected accounts" sub=${`${acctList.length} connected`}>
          <table>
            <thead><tr><th>Provider</th><th>Account</th><th>Environment</th><th>Sources</th><th>Resources</th><th>Response</th><th>Connected</th></tr></thead>
            <tbody>
              ${acctList.map(
                (a) => html`
                  <tr key=${a.id}>
                    <td>${a.prov === 'aws' ? 'AWS' : 'Azure'}</td>
                    <td>${a.name}<small className="num">${a.id}</small></td>
                    <td>${a.env}</td>
                    <td className="num">${a.sources}</td>
                    <td className="num">${a.assets}</td>
                    <td><span className=${a.resp ? 'ok' : ''}>${a.resp ? 'Scoped' : 'Read only'}</span></td>
                    <td className="num">${a.since}</td>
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
