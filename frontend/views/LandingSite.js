import { html } from '../lib/html.js';
import { BrandMark, Icon } from '../lib/icons.js';
import { CAPS } from '../data/demoData.js';
import { HeroReplay } from '../components/HeroReplay.js';
import { onboardingHref } from '../components/AccountSwitcher.js';

export function LandingSite({ theme, onToggleTheme, onOpenApp, onOpenLive, onOpenTour, onOpenLogin, onOpenRegister, setupRequired, authUser }) {
  return html`
    <div id="site">
      <div className="wrap">
        <header className="site-nav">
          <a className="brand" href="#top" aria-label="Forewarn home">
            <${BrandMark} />
            Forewarn
          </a>
          <nav className="links" aria-label="Sections">
            <a href="#welcome" onClick=${(e) => { e.preventDefault(); onOpenTour(); }}>Welcome tour</a>
            <a href="#before">Preemptive defence</a>
            <a href="#loops">How it works</a>
            <a href="#arch">Architecture</a>
            <a href=${onboardingHref()}>Onboard</a>
            ${!authUser && setupRequired && onOpenRegister
              ? html`<a href="#setup" onClick=${(e) => { e.preventDefault(); onOpenRegister(); }}>Register</a>`
              : null}
            ${onOpenLogin
              ? html`<a href="#login" onClick=${(e) => { e.preventDefault(); onOpenLogin(); }}>${authUser ? authUser.name : 'Sign in'}</a>`
              : null}
            <button className="theme-btn" onClick=${onToggleTheme} aria-label=${`Switch to ${theme === 'light' ? 'dark' : 'light'} mode`}>
              <${Icon} name=${theme === 'light' ? 'moon' : 'sun'} />
              ${theme === 'light' ? 'Dark mode' : 'Light mode'}
            </button>
            <button className="btn btn-sm" onClick=${onOpenApp}>Open console</button>
          </nav>
        </header>

        <section className="hero" id="top">
          <div className="hero-eyebrow">
            <span className="hero-ticker">
              <i></i>
              <span>23 LangGraph Agents · Preemptive Cyber Defence · Real-Time Cloud Logs</span>
            </span>
          </div>
          <h1>Contain the attack that has no name yet.</h1>
          <p className="lede">
            Forewarn is a multi-agent security operations centre for AWS, Azure, GCP and GitHub. It fixes known weaknesses, shrinks what attackers can reach, and contains suspicious behaviour even when no CVE or signature exists.
          </p>
          <div className="actions">
            <button className="btn btn-lg" onClick=${onOpenApp}>Open interactive console</button>
            <button className="btn btn-ghost btn-lg" onClick=${onOpenLive}>Connect live backend</button>
            <a className="btn btn-ghost btn-lg" href="#welcome" onClick=${(e) => { e.preventDefault(); onOpenTour(); }}>New here? Take the tour</a>
          </div>
          <div className="hero-stats">
            <span className="tag">1 LangGraph orchestrator hub</span>
            <span className="tag">17 Long-lived agents with memory</span>
            <span className="tag">10 Short-lived specialist types</span>
            <span className="tag">Zero-day virtual patching</span>
            <span className="tag">Multi-cloud log normalizer</span>
          </div>
          <div className="hero-demo replay-win">
            <div className="term-bar">
              <span className="term-dot r"></span>
              <span className="term-dot y"></span>
              <span className="term-dot g"></span>
              <span style=${{ marginLeft: '6px' }}>forewarn-langgraph · live-choreography-replay</span>
            </div>
            <${HeroReplay} autoPlay=${true} />
          </div>
          <p className="caption">
            A simulated exploit of an unknown flaw in a test web application. Nothing here depends on knowing the vulnerability.
          </p>
        </section>

        <section className="band" id="before">
          <h2>Most of the work happens before there is an alert.</h2>
          <p className="intro">
            An alert means something has already gone wrong. Six preemptive capabilities act earlier, and bounded autonomy sets how far the agents may go on their own.
          </p>
          <div className="caps">
            ${CAPS.map(
              ([ic, tone, title, text], idx) => html`
                <div key=${title} className="cap">
                  <span className="cap-idx">0${idx + 1}</span>
                  <div className=${`cap-ic tone-${tone}`}><${Icon} name=${ic} /></div>
                  <h3>${title}</h3>
                  <p>${text}</p>
                </div>
              `
            )}
          </div>
        </section>

        <section className="band" id="loops" style=${{ paddingTop: 0 }}>
          <h2>Three loops run all the time, with or without an alert.</h2>
          <p className="intro">
            Most security teams start working when a tool raises an alert. Forewarn keeps working when everything is quiet, because that is when exposure builds up.
          </p>
          <div className="loops">
            <div className="loop">
              <h3>Prevent</h3>
              <p className="when">On a schedule and on every new asset or CVE</p>
              <p className="what">Known weaknesses are found, ranked by real exposure and fixed before anyone uses them.</p>
              <ol>
                <li>Discover every asset</li>
                <li>Scan for known flaws</li>
                <li>Rank by KEV, EPSS and exposure</li>
                <li>Patch or mitigate</li>
                <li>Rescan to verify</li>
              </ol>
            </div>
            <div className="loop">
              <h3>Harden</h3>
              <p className="when">On every configuration or permission change</p>
              <p className="what">Fewer open doors means an unknown flaw has fewer ways to be reached.</p>
              <ol>
                <li>Watch what is exposed</li>
                <li>Catch misconfigurations</li>
                <li>Remove unused access</li>
                <li>Rotate and rebuild on schedule</li>
                <li>Verify the controls hold</li>
              </ol>
            </div>
            <div className="loop">
              <h3>Detect and respond</h3>
              <p className="when">When behaviour leaves its baseline</p>
              <p className="what">Specialist agents investigate in parallel, and policy contains what they find.</p>
              <ol>
                <li>Detect the anomaly</li>
                <li>Create specialist agents</li>
                <li>Correlate their evidence</li>
                <li>Apply approved containment</li>
                <li>Investigate and recover</li>
              </ol>
            </div>
          </div>
        </section>

        <section className="band" id="arch" style=${{ paddingTop: 0 }}>
          <h2>Built for real cloud telemetry, bounded by code.</h2>
          <p className="intro">
            Every external log (AWS CloudTrail, GuardDuty, Azure Defender, Entra ID, GCP Audit, GitHub, Falco) enters through a schema normalizer into the orchestrator hub. Agents reason inside strict schemas, while routing and enforcement stay deterministic.
          </p>
          <div className="arch-strip">
            <div className="arch-card">
              <b>1. Cloud & SIEM Normalizer</b>
              <p>Parses CloudTrail Records, GuardDuty, Azure Defender/Entra, GCP Audit, GitHub Audit, Falco & NDJSON streams.</p>
            </div>
            <div className="arch-arrow" aria-hidden="true">→</div>
            <div className="arch-card">
              <b>2. Hub & 17 Long-Lived Agents</b>
              <p>Persistent SQLite memory for false-positive scoring, behavioural baselines, attack paths, CISA KEV & EPSS intel.</p>
            </div>
            <div className="arch-arrow" aria-hidden="true">→</div>
            <div className="arch-card">
              <b>3. 10 Short-Lived Specialists</b>
              <p>Spawned per case under strict timeouts for domain investigation, threat hunts, patch planning & verification.</p>
            </div>
            <div className="arch-arrow" aria-hidden="true">→</div>
            <div className="arch-card">
              <b>4. Fixed-Rule Policy Gateway</b>
              <p>Acts autonomously only on reversible actions above confidence caps; high-impact changes pause for human approval.</p>
            </div>
          </div>
        </section>

        <section className="closing">
          <h2>Watch three days of operations, or stream live cloud logs.</h2>
          <p>
            Explore the scripted scenario on Meridian Bank / Asteria Retail, or switch the Tenant selector to Live backend to stream real cloud logs via SSE.
          </p>
          <div className="actions">
            <button className="btn btn-lg" onClick=${onOpenApp}>Open interactive console</button>
            <button className="btn btn-ghost btn-lg" onClick=${onOpenLive}>Open live backend mode</button>
          </div>
        </section>

        <footer className="site-foot">
          Forewarn Autonomous SOC Console · React 18 + Real-Time SSE Backend + Cloud Log Normalizer ·{' '}
          <a href="https://github.com/SATYASAI-UPPALA/Forewarn" target="_blank" rel="noreferrer">Source (AGPL-3.0)</a>
        </footer>
      </div>
    </div>
  `;
}
