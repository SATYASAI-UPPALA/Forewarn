"""Multi-provider LLM reasoning layer (Anthropic Claude, Claude on Google Vertex AI, NVIDIA NIM).

Optional: with no API key configured every agent falls back cleanly to fixed rules.

Claude on Vertex AI signs in with a Google service-account key file. Its path comes from VERTEX_CREDENTIALS_FILE,
GOOGLE_APPLICATION_CREDENTIALS or llm.vertex_credentials_file in config.json; failing those, a keys.json next to
the backend folder is used. The key is read from that file at start and is never stored or logged.

Safety: alert text is attacker-controlled. It is passed inside <data>...</data>, the reply
is constrained to a JSON schema, and callers only ever read enum, number and summary fields
from it. Nothing the model returns can name an action; the playbook and policy engine do that.
"""
import datetime
import email.utils
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request


DEFAULT_NVIDIA_URL = 'https://integrate.api.nvidia.com/v1'
DEFAULT_NVIDIA_MODEL = 'nvidia/nemotron-3-ultra-550b-a55b'
DEFAULT_ANTHROPIC_MODEL = 'claude-opus-5-5'
DEFAULT_VERTEX_REGION = 'global'
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _vertex_credentials(info):
    """Google credentials for a service-account key that still work when this machine's clock is wrong.

    Google rejects a sign-in request whose timestamp is more than a few minutes off, so the stock library fails
    on a host with a skewed clock. This reads the real time from Google's own reply and signs with that.
    """
    from google.auth import _helpers, credentials, crypt, jwt

    class ServiceAccount(credentials.Credentials):
        def __init__(self):
            super().__init__()
            self._signer = crypt.RSASigner.from_service_account_info(info)

        def refresh(self, request):
            uri = info.get('token_uri') or 'https://oauth2.googleapis.com/token'
            real = time.time()
            try:
                stamp = urllib.request.urlopen(urllib.request.Request(uri, method='HEAD'), timeout=10).headers.get('Date')
            except urllib.error.HTTPError as e:      # the endpoint answers HEAD with an error, which still carries the time
                stamp = e.headers.get('Date')
            except OSError:
                stamp = None
            if stamp:
                try:
                    real = email.utils.parsedate_to_datetime(stamp).timestamp()
                except (TypeError, ValueError):
                    pass
            now = int(real)
            assertion = jwt.encode(self._signer, {
                'iss': info['client_email'], 'scope': 'https://www.googleapis.com/auth/cloud-platform',
                'aud': uri, 'iat': now, 'exp': now + 3600,
            })
            body = urllib.parse.urlencode({'grant_type': 'urn:ietf:params:oauth:grant-type:jwt-bearer', 'assertion': assertion}).encode()
            with urllib.request.urlopen(urllib.request.Request(uri, data=body), timeout=20) as r:
                reply = json.load(r)
            self.token = reply['access_token']
            # Expiry is checked against the local clock, so it is set relative to the local clock.
            self.expiry = _helpers.utcnow() + datetime.timedelta(seconds=max(60, int(reply.get('expires_in', 3600)) - 300))

    return ServiceAccount()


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
        self.vertex_file = self._find_vertex_file(llm_cfg)
        self.vertex_region = os.environ.get('VERTEX_REGION') or llm_cfg.get('vertex_region') or DEFAULT_VERTEX_REGION
        self.vertex_project = os.environ.get('VERTEX_PROJECT_ID') or llm_cfg.get('vertex_project_id') or ''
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
        self.schema_in_prompt = False   # set when the platform refuses the structured-output feature

        if want is False:
            self.why = 'LLM reasoning disabled in config.json. Agents use fixed rules.'
            return

        chosen = self._pick_provider(pref)
        if not chosen:
            self.why = 'No ANTHROPIC_API_KEY, Vertex AI key file or NVIDIA_API_KEY found. Agents use fixed rules.'
            return

        if chosen == 'anthropic':
            self._init_anthropic()
        elif chosen == 'vertex':
            self._init_vertex()
        else:
            self._init_nvidia()

    @staticmethod
    def _find_vertex_file(llm_cfg):
        named = os.environ.get('VERTEX_CREDENTIALS_FILE') or os.environ.get('GOOGLE_APPLICATION_CREDENTIALS') or llm_cfg.get('vertex_credentials_file')
        if named:
            path = named if os.path.isabs(named) else os.path.join(REPO_ROOT, named)
            return path if os.path.isfile(path) else ''
        path = os.path.join(REPO_ROOT, 'keys.json')
        return path if os.path.isfile(path) else ''

    def _pick_provider(self, pref):
        if pref == 'anthropic':
            return 'anthropic' if self.anthropic_key else None
        if pref == 'vertex':
            return 'vertex' if self.vertex_file else None
        if pref == 'nvidia':
            return 'nvidia' if self.nvidia_key else None
        if self.anthropic_key:
            return 'anthropic'
        if self.vertex_file:
            return 'vertex'
        if self.nvidia_key:
            return 'nvidia'
        return None

    def _init_vertex(self):
        try:
            import anthropic
            from anthropic import AnthropicVertex
            with open(self.vertex_file, encoding='utf-8-sig') as f:
                info = json.load(f)
            if info.get('type') != 'service_account':
                self.why = 'The Vertex AI key file is not a Google service-account key. Agents use fixed rules.'
                return
            self.anthropic = anthropic
            self.client = AnthropicVertex(
                project_id=self.vertex_project or info['project_id'],
                region=self.vertex_region,
                credentials=_vertex_credentials(info),
            )
            self.provider = 'vertex'
            self.model = self.anthropic_model
            self.enabled = True
            self.why = f'Connected to Claude on Google Vertex AI ({self.model}, {self.vertex_region}).'
        except ImportError as e:
            self.why = f'Vertex AI support is not installed (pip install "anthropic[vertex]"): {e}'
        except Exception as e:
            self.why = f'Could not set up Vertex AI: {type(e).__name__}. Agents use fixed rules.'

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
        if self.provider in ('anthropic', 'vertex'):
            return self._ask_anthropic(role, data, schema, agent, effort)
        if self.provider == 'nvidia':
            return self._ask_nvidia(role, data, schema, agent, effort)
        return None

    def _ask_anthropic(self, role, data, schema, agent, effort='low'):
        from .agents.prompts import GUARD
        a = self.anthropic
        request = dict(
            model=self.model, max_tokens=4000,
            system=GUARD + ' ' + role,
            output_config={'effort': effort, 'format': {'type': 'json_schema', 'schema': schema}},
            messages=[{'role': 'user', 'content': '<data>\n' + json.dumps(data, default=str)[:60000] + '\n</data>'}],
        )
        try:
            if self.provider == 'vertex':
                # Vertex AI has no server-side fallbacks; a refusal is handled below by falling back to the rules.
                r = self._ask_vertex(request, schema, agent)
            else:
                r = self.client.beta.messages.create(betas=['server-side-fallback-2026-07-01'], fallbacks='default', **request)
            if r.stop_reason in ('refusal', 'max_tokens'):
                self.store.event('WARN', agent, 'llm.no_answer', f'Model stopped with {r.stop_reason}; using rules')
                return None
            return _validate_against_schema(
                _extract_json(next(b.text for b in r.content if b.type == 'text')), schema
            )
        except (a.AuthenticationError, a.PermissionDeniedError):
            self.enabled, self.why = False, 'Model credentials were rejected. Agents use fixed rules.'
            self.store.event('ALERT', agent, 'llm.auth_failed', self.why)
        except a.RateLimitError:
            self.store.event('WARN', agent, 'llm.rate_limited', 'Rate limited after retries; using rules')
        except a.APIStatusError as e:
            self.store.event('WARN', agent, 'llm.error', f'API error {e.status_code}; using rules')
        except a.APIConnectionError:
            self.store.event('WARN', agent, 'llm.error', 'Could not reach the API; using rules')
        except (StopIteration, ValueError):
            self.store.event('WARN', agent, 'llm.bad_reply', 'Reply was not valid JSON; using rules')
        except Exception as e:
            if self.provider != 'vertex':
                raise
            # Google sign-in failures (bad key, no network) surface here rather than as an API error.
            self.store.event('WARN', agent, 'llm.error', f'Vertex AI sign-in failed ({type(e).__name__}); using rules')
        return None

    def _ask_vertex(self, request, schema, agent):
        """Send one request to Claude on Vertex AI.

        A Google Cloud organization can switch off the structured-output feature for partner models. When it has,
        the schema goes into the prompt instead and the reply is checked here against the required fields and enums.
        """
        if not self.schema_in_prompt:
            try:
                return self.client.messages.create(**request)
            except self.anthropic.BadRequestError as e:
                if 'structured_outputs' not in str(e):
                    raise
                self.schema_in_prompt = True
                self.store.event('NOTICE', agent, 'llm.schema_in_prompt',
                                 'Structured outputs are switched off for this Google Cloud project; replies are checked against the schema locally instead')
        plain = dict(request)
        plain['output_config'] = {'effort': request['output_config']['effort']}
        plain['system'] = (
            request['system'] + ' Output format requirement: respond with ONLY a single valid JSON object matching this exact '
            'JSON Schema (no markdown, no prose outside JSON): ' + json.dumps(schema or {}, separators=(',', ':'))
        )
        return self.client.messages.create(**plain)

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
