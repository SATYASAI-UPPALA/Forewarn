"""Claude reasoning layer. Optional: with no credentials every agent falls back to fixed rules.

Safety: alert text is attacker-controlled. It is passed as data, the reply is constrained to a
JSON schema, and callers only ever read enum, number and summary fields from it. Nothing the
model returns can name an action; the playbook and the policy engine do that.
"""
import json
import os

from .agents.prompts import GUARD


class LLM:
    def __init__(self, cfg, store):
        self.store = store
        self.model = cfg.get('llm', {}).get('model', 'claude-opus-5-5')
        self.client, self.enabled, self.why = None, False, ''
        want = cfg.get('llm', {}).get('enabled', 'auto')
        has_creds = bool(os.environ.get('ANTHROPIC_API_KEY') or os.environ.get('ANTHROPIC_AUTH_TOKEN'))
        if want is False or (want == 'auto' and not has_creds):
            self.why = 'No Anthropic credentials in the environment. Agents use fixed rules.'
            return
        try:
            import anthropic
            self.anthropic = anthropic
            self.client = anthropic.Anthropic()
            self.enabled = True
        except Exception as e:
            self.why = f'Anthropic SDK unavailable: {e}'

    def ask(self, role, data, schema, agent, effort='low'):
        """One structured call. Returns a dict matching schema, or None (caller falls back to rules)."""
        if not self.enabled:
            return None
        a = self.anthropic
        try:
            r = self.client.beta.messages.create(
                model=self.model, max_tokens=4000,
                betas=['server-side-fallback-2026-07-01'], fallbacks='default',
                system=GUARD + ' ' + role,
                output_config={'effort': effort, 'format': {'type': 'json_schema', 'schema': schema}},
                messages=[{'role': 'user', 'content': '<data>\n' + json.dumps(data, default=str)[:60000] + '\n</data>'}])
            if r.stop_reason in ('refusal', 'max_tokens'):
                self.store.event('WARN', agent, 'llm.no_answer', f'Model stopped with {r.stop_reason}; using rules')
                return None
            return json.loads(next(b.text for b in r.content if b.type == 'text'))
        except a.AuthenticationError:
            self.enabled, self.why = False, 'Anthropic credentials were rejected. Agents use fixed rules.'
            self.store.event('ALERT', agent, 'llm.auth_failed', self.why)
        except a.RateLimitError:
            self.store.event('WARN', agent, 'llm.rate_limited', 'Rate limited after retries; using rules')
        except a.APIStatusError as e:
            self.store.event('WARN', agent, 'llm.error', f'API error {e.status_code}; using rules')
        except a.APIConnectionError:
            self.store.event('WARN', agent, 'llm.error', 'Could not reach the API; using rules')
        except (StopIteration, ValueError):
            self.store.event('WARN', agent, 'llm.bad_reply', 'Reply was not valid JSON; using rules')
        return None
