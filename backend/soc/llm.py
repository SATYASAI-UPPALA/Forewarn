"""Multi-provider LLM reasoning layer (NVIDIA NIM & Anthropic Claude).

Optional: with no API key configured every agent falls back cleanly to fixed rules.

Safety: alert text is attacker-controlled. It is passed inside <data>...</data>, the reply
is constrained to a JSON schema, and callers only ever read enum, number and summary fields
from it. Nothing the model returns can name an action; the playbook and policy engine do that.
"""
import json
import os
import re


DEFAULT_NVIDIA_URL = 'https://integrate.api.nvidia.com/v1'
DEFAULT_NVIDIA_MODEL = 'nvidia/nemotron-3-ultra-550b-a55b'
DEFAULT_ANTHROPIC_MODEL = 'claude-opus-5-5'


def _extract_json(text):
    """Parse JSON from raw model text, stripping <think> tags or markdown code fences."""
    cleaned = re.sub(r'<think>.*?</think>', '', (text or ''), flags=re.S).strip()
    if cleaned.startswith('```'):
        cleaned = re.sub(r'^```(?:json)?\s*|\s*```$', '', cleaned, flags=re.S).strip()
    try:
        return json.loads(cleaned)
    except ValueError:
        m = re.search(r'\{.*\}', cleaned, flags=re.S)
        if m:
            return json.loads(m.group(0))
        raise


def _validate_against_schema(obj, schema):
    """Verify parsed reply is a dict containing required keys and valid enum choices."""
    if not isinstance(obj, dict):
        raise ValueError('Model reply is not a JSON object')
    for req in (schema or {}).get('required', []):
        if req not in obj:
            raise ValueError(f'Missing required field: {req}')
    props = (schema or {}).get('properties', {})
    for k, spec in props.items():
        if k in obj and isinstance(spec, dict) and 'enum' in spec and obj[k] not in spec['enum']:
            raise ValueError(f'Invalid enum value for {k}: {obj[k]}')
    return obj


class LLM:
    def __init__(self, cfg, store):
        self.store = store
        llm_cfg = cfg.get('llm', {}) if isinstance(cfg, dict) else {}
        want = llm_cfg.get('enabled', 'auto')
        pref = (os.environ.get('LLM_PROVIDER') or llm_cfg.get('provider') or 'auto').lower()

        self.nvidia_key = os.environ.get('NVIDIA_API_KEY') or llm_cfg.get('nvidia_api_key') or ''
        self.anthropic_key = (
            os.environ.get('ANTHROPIC_API_KEY')
            or os.environ.get('ANTHROPIC_AUTH_TOKEN')
            or llm_cfg.get('anthropic_api_key')
            or ''
        )
        self.nvidia_url = (
            os.environ.get('NVIDIA_BASE_URL')
            or llm_cfg.get('nvidia_base_url')
            or DEFAULT_NVIDIA_URL
        ).rstrip('/')
        self.nvidia_model = (
            os.environ.get('NVIDIA_MODEL')
            or llm_cfg.get('nvidia_model')
            or (llm_cfg.get('model') if pref == 'nvidia' and llm_cfg.get('model') else DEFAULT_NVIDIA_MODEL)
        )
        self.anthropic_model = (
            os.environ.get('ANTHROPIC_MODEL')
            or llm_cfg.get('anthropic_model')
            or (llm_cfg.get('model') if pref != 'nvidia' and llm_cfg.get('model') else DEFAULT_ANTHROPIC_MODEL)
        )

        self.provider = None
        self.model = None
        self.client, self.anthropic, self.enabled, self.why = None, None, False, ''

        if want is False:
            self.why = 'LLM reasoning disabled in config.json. Agents use fixed rules.'
            return

        chosen = self._pick_provider(pref)
        if not chosen:
            self.why = 'No NVIDIA_API_KEY or ANTHROPIC_API_KEY in environment. Agents use fixed rules.'
            return

        if chosen == 'anthropic':
            self._init_anthropic()
        else:
            self._init_nvidia()

    def _pick_provider(self, pref):
        if pref == 'anthropic':
            return 'anthropic' if self.anthropic_key else None
        if pref == 'nvidia':
            return 'nvidia' if self.nvidia_key else None
        if self.anthropic_key:
            return 'anthropic'
        if self.nvidia_key:
            return 'nvidia'
        return None

    def _init_anthropic(self):
        try:
            import anthropic
            self.anthropic = anthropic
            self.client = anthropic.Anthropic(api_key=self.anthropic_key) if os.environ.get('ANTHROPIC_API_KEY') else anthropic.Anthropic()
            self.provider = 'anthropic'
            self.model = self.anthropic_model
            self.enabled = True
            self.why = f'Connected to Anthropic ({self.model}).'
        except Exception as e:
            self.why = f'Anthropic SDK unavailable: {e}'

    def _init_nvidia(self):
        try:
            import requests
            self._requests = requests
            self.provider = 'nvidia'
            self.model = self.nvidia_model
            self.enabled = True
            self.why = f'Connected to NVIDIA NIM ({self.model}).'
        except Exception as e:
            self.why = f'NVIDIA HTTP client unavailable: {e}'

    def ask(self, role, data, schema, agent, effort='low'):
        """One structured call. Returns a dict matching schema, or None (caller falls back to rules)."""
        if not self.enabled:
            return None
        if self.provider == 'anthropic':
            return self._ask_anthropic(role, data, schema, agent, effort)
        if self.provider == 'nvidia':
            return self._ask_nvidia(role, data, schema, agent, effort)
        return None

    def _ask_anthropic(self, role, data, schema, agent, effort='low'):
        from .agents.prompts import GUARD
        a = self.anthropic
        try:
            r = self.client.beta.messages.create(
                model=self.model, max_tokens=4000,
                betas=['server-side-fallback-2026-07-01'], fallbacks='default',
                system=GUARD + ' ' + role,
                output_config={'effort': effort, 'format': {'type': 'json_schema', 'schema': schema}},
                messages=[{'role': 'user', 'content': '<data>\n' + json.dumps(data, default=str)[:60000] + '\n</data>'}],
            )
            if r.stop_reason in ('refusal', 'max_tokens'):
                self.store.event('WARN', agent, 'llm.no_answer', f'Model stopped with {r.stop_reason}; using rules')
                return None
            return _validate_against_schema(
                json.loads(next(b.text for b in r.content if b.type == 'text')), schema
            )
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

    def _ask_nvidia(self, role, data, schema, agent, effort='low'):
        from .agents.prompts import GUARD
        max_tokens = {'low': 900, 'medium': 1600, 'high': 2500}.get(effort, 1200)
        schema_str = json.dumps(schema or {}, separators=(',', ':'))
        sys_msg = (
            f'{GUARD} {role} '
            f'Output format requirement: Respond with ONLY a single valid JSON object matching this exact JSON Schema '
            f'(no markdown, no prose outside JSON): {schema_str}'
        )
        payload = {
            'model': self.model,
            'messages': [
                {'role': 'system', 'content': sys_msg},
                {'role': 'user', 'content': '<data>\n' + json.dumps(data, default=str)[:48000] + '\n</data>'},
            ],
            'temperature': 0.1 if effort == 'low' else 0.15,
            'top_p': 0.9,
            'max_tokens': max_tokens,
            'response_format': {'type': 'json_object'},
        }
        headers = {
            'Authorization': f'Bearer {self.nvidia_key}',
            'Content-Type': 'application/json',
        }
        url = f'{self.nvidia_url}/chat/completions'
        try:
            r = self._requests.post(url, headers=headers, json=payload, timeout=35)
            if r.status_code in (400, 422) and 'response_format' in r.text:
                payload.pop('response_format', None)
                r = self._requests.post(url, headers=headers, json=payload, timeout=35)
            if r.status_code in (401, 403):
                self.enabled = False
                self.why = f'NVIDIA API key rejected ({r.status_code}). Agents use fixed rules.'
                self.store.event('ALERT', agent, 'llm.auth_failed', self.why)
                return None
            if r.status_code == 429:
                self.store.event('WARN', agent, 'llm.rate_limited', 'NVIDIA API rate limited; using rules')
                return None
            if not r.ok:
                self.store.event('WARN', agent, 'llm.error', f'NVIDIA API error {r.status_code}; using rules')
                return None
            body = r.json()
            choice = (body.get('choices') or [{}])[0]
            content = (choice.get('message') or {}).get('content', '')
            parsed = _extract_json(content)
            return _validate_against_schema(parsed, schema)
        except self._requests.RequestException:
            self.store.event('WARN', agent, 'llm.error', 'Could not reach NVIDIA NIM API; using rules')
        except (ValueError, KeyError, IndexError):
            self.store.event('WARN', agent, 'llm.bad_reply', 'NVIDIA reply was not valid schema JSON; using rules')
        return None
