"""Read-only cloud connectors. They use the standard credential chains; this service never stores a key.

NOT YET TESTED AGAINST A LIVE ACCOUNT. No AWS or Azure credentials were available when this was written.
Treat both as a first draft to verify in a test account before relying on them.

AWS needs:   pip install boto3            and credentials from the normal chain (role, SSO, env).
Azure needs: pip install azure-identity   and "azure": {"enabled": true, "subscription_id": "..."} in config.json.
"""
import datetime
import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from .normalizer import normalize_event

SEV = lambda n: 'critical' if n >= 9 else 'high' if n >= 7 else 'medium' if n >= 4 else 'low'

ARM_SCOPE = 'https://management.azure.com/.default'
LOGS_SCOPE = 'https://api.loganalytics.io/.default'
GRAPH_SCOPE = 'https://graph.microsoft.com/.default'
# Windows logon types a person (or a remote session) produces; services, batch jobs and unlocks of the console are left out
LOGON_TYPES = {2: 'interactive', 3: 'network', 7: 'unlock', 10: 'remote desktop', 11: 'cached'}


def _iso_ts(s):
    """'2026-12-17T15:30:07.1234567Z' -> epoch seconds, or None."""
    try:
        s = str(s).replace('Z', '+00:00')
        if '.' in s:                       # Azure gives seven fractional digits; fromisoformat takes six
            head, _, tail = s.partition('.')
            frac = ''.join(ch for ch in tail if ch.isdigit())
            s = head + '.' + frac[:6].ljust(6, '0') + tail[len(frac):]
        return datetime.datetime.fromisoformat(s).timestamp()
    except (TypeError, ValueError):
        return None


def _clean_ip(v):
    """A usable address, or None. Activity Log addresses can carry a port; logon records use '-' for none."""
    v = str(v or '').strip()
    if v.count(':') == 1:
        v = v.split(':')[0]
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return None
    return None if ip.is_loopback or ip.is_unspecified else str(ip)


def _vm_name(resource_id):
    parts = (resource_id or '').split('/')
    low = [p.lower() for p in parts]
    if 'virtualmachines' in low and len(parts) > low.index('virtualmachines') + 1:
        return parts[low.index('virtualmachines') + 1]
    return None


def _verb(op):
    """Control-plane operation -> the behaviour verb the knowledge graph understands."""
    if 'roleassignments' in op or 'roledefinitions' in op:
        return 'grant'
    if any(k in op for k in ('listkeys', 'listaccountsas', 'listservicesas', 'secrets', '/read')):
        return 'read'
    if any(k in op for k in ('runcommand', 'extensions', '/delete', 'deallocate', 'poweroff')):
        return 'exec'
    return 'access'


class Connector:
    name = 'cloud'

    def __init__(self, cfg, store):
        self.cfg, self.store, self.connected, self.detail = cfg, store, False, 'Not configured'
        self.last_poll, self.last_count = None, 0
        for attempt in range(4):                 # one dropped connection at start-up must not leave the account off for the whole run
            try:
                self.connect()
                break
            except Exception as e:
                self.detail = f'{type(e).__name__}: {e}'
                if attempt < 3 and any(w in type(e).__name__ + str(e) for w in ('Timeout', 'timed out', 'Connection', 'URLError', '10060')):
                    time.sleep(5 * (attempt + 1))
                    continue
                break

    def connect(self): ...
    def poll(self): return []          # new alerts, as dicts for Orchestrator.ingest
    def exposures(self): return []     # public exposure findings
    def discover_assets(self): return []   # discovered cloud assets across domains
    def lookup(self, entities): return []   # evidence lines for an investigation

    def info(self):
        return dict(name=self.name, connected=self.connected, detail=self.detail, last_poll=self.last_poll, last_count=self.last_count)


class AWSConnector(Connector):
    name = 'AWS'

    def connect(self):
        c = self.cfg.get('aws', {})
        if c.get('enabled', 'auto') is False:
            return
        try:
            import boto3
        except ImportError:
            self.detail = 'boto3 is not installed'
            return
        self.session = boto3.Session(region_name=c.get('region'))
        if self.session.get_credentials() is None:
            self.detail = 'No AWS credentials found in the standard chain'
            return
        ident = self.session.client('sts').get_caller_identity()
        self.connected, self.detail = True, f"Account {ident['Account']}, region {self.session.region_name}"

    def poll(self):
        gd, out = self.session.client('guardduty'), []
        since = self.store.mem_get('aws', 'last_poll', time.time() - 3600)
        self.store.mem_set('aws', 'last_poll', time.time())
        for det in gd.list_detectors().get('DetectorIds', []):
            ids = gd.list_findings(DetectorId=det, FindingCriteria={'Criterion': {'updatedAt': {'Gte': int(since * 1000)}}}, MaxResults=50).get('FindingIds', [])
            for f in (gd.get_findings(DetectorId=det, FindingIds=ids).get('Findings', []) if ids else []):
                res, act = f.get('Resource', {}), f.get('Service', {}).get('Action', {})
                ip = (act.get('NetworkConnectionAction', {}).get('RemoteIpDetails', {}) or act.get('AwsApiCallAction', {}).get('RemoteIpDetails', {})).get('IpAddressV4')
                t = f.get('Type', '')
                out.append(dict(source='AWS GuardDuty', rule=t, title=f.get('Title', t), description=f.get('Description', ''), severity=SEV(f.get('Severity', 4)),
                                category='identity' if 'IAMUser' in t else 'workload' if ('EC2' in t or 'Runtime' in t or 'Kubernetes' in t) else 'cloud',
                                entities=dict(host=res.get('InstanceDetails', {}).get('InstanceId'), user=res.get('AccessKeyDetails', {}).get('UserName'),
                                              resource=(res.get('S3BucketDetails') or [{}])[0].get('Name'), account=f.get('AccountId'), ip=ip),
                                raw={'guardduty_id': f.get('Id')}))
        if self.cfg.get('aws', {}).get('poll_cloudtrail'):
            ct = self.session.client('cloudtrail')
            seen = set(self.store.mem_get('aws', 'ct_seen', []))
            high_events = {'StopLogging', 'DeleteTrail', 'CreateAccessKey', 'AttachUserPolicy', 'AttachRolePolicy', 'AuthorizeSecurityGroupIngress', 'PutBucketPolicy', 'ConsoleLogin'}
            for ev in ct.lookup_events(StartTime=since, MaxResults=50).get('Events', []):
                eid = ev.get('EventId')
                if not eid or eid in seen or ev.get('EventName') not in high_events:
                    continue
                seen.add(eid)
                try:
                    raw_ev = json.loads(ev.get('CloudTrailEvent', '{}'))
                    norm, _ = normalize_event(raw_ev)
                    out.append(norm)
                except Exception:
                    pass
            self.store.mem_set('aws', 'ct_seen', sorted(seen)[-2000:])
        self.last_poll, self.last_count = time.time(), len(out)
        return out

    def exposures(self):
        out, ec2 = [], self.session.client('ec2')
        for sg in ec2.describe_security_groups().get('SecurityGroups', []):
            for p in sg.get('IpPermissions', []):
                if any(r.get('CidrIp') == '0.0.0.0/0' for r in p.get('IpRanges', [])) and p.get('FromPort') not in (80, 443):
                    port = p.get('FromPort', 'all')
                    out.append(dict(key=f"sg:{sg['GroupId']}:{port}", title=f"Security group {sg['GroupId']} is open to the internet on port {port}",
                                    severity='high' if port in (22, 3389, 3306, 5432, 6379, 9200, 'all') else 'medium', entities={'resource': sg['GroupId']},
                                    detail=f"Group \"{sg.get('GroupName')}\" allows 0.0.0.0/0."))
        return out

    def lookup(self, entities):
        ct, out = self.session.client('cloudtrail'), []
        for attr, val in (('Username', entities.get('user')), ('ResourceName', entities.get('resource'))):
            if val:
                for ev in ct.lookup_events(LookupAttributes=[{'AttributeKey': attr, 'AttributeValue': val}], MaxResults=10).get('Events', []):
                    out.append(f"CloudTrail: {ev.get('EventName')} by {ev.get('Username')} at {ev.get('EventTime')}")
        return out


class AzureConnector(Connector):
    name = 'Azure'

    def connect(self):
        c = self.cfg.get('azure', {})
        if not c.get('enabled') or not c.get('subscription_id'):
            return
        try:
            from azure.identity import DefaultAzureCredential
        except ImportError:
            self.detail = 'azure-identity is not installed'
            return
        self.cred, self.sub = DefaultAzureCredential(), c['subscription_id']
        sub_info = self._get(f'/subscriptions/{self.sub}?api-version=2022-12-01')
        sub_name = sub_info.get('displayName') or 'Azure'
        tenant = sub_info.get('tenantId') or os.environ.get('AZURE_TENANT_ID', '')
        self.connected = True
        self.detail = f"{sub_name} ({self.sub})" + (f" · Tenant {tenant[:8]}..." if tenant else '')
        self.last_score = None

    def _get(self, path):
        token = self.cred.get_token('https://management.azure.com/.default').token
        url = 'https://management.azure.com' + path
        headers = {'Authorization': 'Bearer ' + token}
        try:
            import requests
            r = requests.get(url, headers=headers, timeout=20)
            r.raise_for_status()
            return r.json()
        except ImportError:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=20) as r:
                return json.load(r)

    def secure_score(self):
        try:
            vals = self._get(f'/subscriptions/{self.sub}/providers/Microsoft.Security/secureScores?api-version=2020-01-01').get('value', [])
            if vals:
                sc = (vals[0].get('properties') or {}).get('score') or {}
                if sc.get('max'):
                    self.last_score = {
                        'current': round(float(sc.get('current', 0)), 2),
                        'max': round(float(sc.get('max', 1)), 2),
                        'pct': round(float(sc.get('percentage', 0)) * 100),
                    }
                    return self.last_score
        except Exception:
            pass
        return self.last_score

    _PRIV_KEYWORDS = ('owner', 'contributor', 'administrator', 'admin', 'responder', 'operator', 'writer', 'manager')

    @classmethod
    def classify_role(cls, role_name):
        rl = (role_name or '').lower()
        return 'privileged' if any(k in rl for k in cls._PRIV_KEYWORDS) else 'non_privileged'

    def role_definitions(self):
        cache = getattr(self, '_role_defs_cache', None)
        if cache:
            return cache
        try:
            vals = self._get(f'/subscriptions/{self.sub}/providers/Microsoft.Authorization/roleDefinitions?api-version=2022-04-01').get('value', [])
            defs = {d['id'].lower(): (d.get('properties') or {}).get('roleName', '') for d in vals if d.get('id')}
            if defs:
                self._role_defs_cache = defs
            return defs
        except Exception:
            return {}

    def role_assignments(self):
        try:
            return self._get(f'/subscriptions/{self.sub}/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01').get('value', [])
        except Exception:
            return []

    def enriched_role_assignments(self):
        """Aggregate Azure RBAC role assignments by principal with resolved role names and privilege tiers."""
        defs = self.role_definitions()
        by_pid = {}
        for ra in self.role_assignments():
            rp = ra.get('properties') or {}
            pid = rp.get('principalId')
            if not pid:
                continue
            ptype = rp.get('principalType') or 'Principal'
            rdid = (rp.get('roleDefinitionId') or '').lower()
            rname = defs.get(rdid) or (rdid.split('/')[-1] if rdid else 'Reader')
            scope = (rp.get('scope') or '').split('/')[-1] or 'subscription'
            tier = self.classify_role(rname)
            rec = by_pid.setdefault(pid, {
                'principal_id': pid,
                'principal_type': ptype,
                'roles': [],
                'scopes': [],
                'privilege_tier': 'non_privileged',
            })
            if rname and rname not in rec['roles']:
                rec['roles'].append(rname)
            if scope and scope not in rec['scopes']:
                rec['scopes'].append(scope)
            if tier == 'privileged':
                rec['privilege_tier'] = 'privileged'
        return list(by_pid.values())

    def entra_identities(self):
        """Fetch bulk Microsoft Entra ID users & directory roles if Graph User.Read.All / Directory.Read.All is granted."""
        try:
            tok = self._token('https://graph.microsoft.com/.default')
            hdrs = {'Authorization': 'Bearer ' + tok, 'Accept': 'application/json'}
            ru = self._req.get(
                'https://graph.microsoft.com/v1.0/users?$top=200&$select=id,displayName,userPrincipalName,userType,accountEnabled,jobTitle,department',
                headers=hdrs,
                timeout=15,
            )
            if not ru.ok:
                return {'connected': False, 'status': ru.status_code, 'users': [], 'dir_roles': {}}
            users = ru.json().get('value', [])
            dir_roles = {}
            rd = self._req.get('https://graph.microsoft.com/v1.0/directoryRoles?$expand=members', headers=hdrs, timeout=15)
            if rd.ok:
                for role in rd.json().get('value', []):
                    rname = role.get('displayName') or 'Directory Role'
                    for mem in role.get('members', []):
                        mid = mem.get('id')
                        if mid:
                            dir_roles.setdefault(mid, []).append(rname)
            return {'connected': True, 'status': 200, 'users': users, 'dir_roles': dir_roles}
        except Exception:
            return {'connected': False, 'status': 0, 'users': [], 'dir_roles': {}}

    def poll(self):
        seen = set(self.store.mem_get('azure', 'seen', []))
        act_seen = set(self.store.mem_get('azure', 'act_seen', []))
        out = []

        # 1. Microsoft Defender for Cloud security alerts
        try:
            alerts = self._get(f'/subscriptions/{self.sub}/providers/Microsoft.Security/alerts?api-version=2022-01-01').get('value', [])
        except Exception:
            alerts = []
        for al in alerts:
            p = al.get('properties', {})
            if al['name'] in seen or p.get('status') != 'Active':
                continue
            seen.add(al['name'])
            out.append(dict(
                source='Microsoft Defender for Cloud',
                rule=p.get('alertType', ''),
                title=p.get('alertDisplayName', ''),
                description=p.get('description', ''),
                severity={'High': 'high', 'Medium': 'medium', 'Low': 'low'}.get(p.get('severity'), 'low'),
                category='cloud',
                entities=dict(resource=p.get('compromisedEntity'), account=self.sub),
                raw={'defender_id': al['name']},
            ))

        # 2. Azure Activity Logs (control-plane changes: RBAC writes, NSG/VM/Storage edits, ServiceHealth)
        try:
            act_vals = self.activity_events(14)
        except Exception:
            act_vals = []

        for ev in act_vals[:120]:
            eid = ev.get('eventDataId') or ev.get('id')
            st_val = (ev.get('status') or {}).get('value') or ''
            if not eid or eid in act_seen or st_val.lower() in ('started', 'accepted'):
                continue
            op_val = ((ev.get('operationName') or {}).get('value') or '').lower()
            op_lbl = (ev.get('operationName') or {}).get('localizedValue') or op_val or 'Azure operation'
            lvl = (ev.get('level') or 'Informational').lower()
            is_sensitive = any(k in op_val for k in ('roleassignments', 'security', 'networksecuritygroups', 'virtualmachines', 'storageaccounts', 'cognitiveservices', 'policyassignments', 'deployments/write'))
            if not is_sensitive and lvl not in ('critical', 'error', 'warning'):
                continue
            act_seen.add(eid)
            caller = ev.get('caller') or 'azure-control-plane'
            res_id = ev.get('resourceId') or ''
            res_name = res_id.split('/')[-1] if res_id else ev.get('resourceGroupName') or 'subscription'
            sev = 'high' if ('roleassignments' in op_val or lvl in ('critical', 'error')) else 'medium' if ('security' in op_val or 'network' in op_val) else 'low'
            cat = 'identity' if 'roleassignments' in op_val or 'authorization' in op_val else 'workload' if 'virtualmachines' in op_val else 'cloud'
            out.append(dict(
                source='Azure Activity Log',
                ts=_iso_ts(ev.get('eventTimestamp')),      # when it happened, not when it was pulled: behaviour baselines depend on the hour
                rule=op_val or 'azure.activity',
                title=f"Azure: {op_lbl} ({res_name})",
                description=f"Caller {caller} executed {op_lbl} with status {st_val or 'Succeeded'} in subscription {self.sub}.",
                severity=sev,
                category=cat,
                entities=dict(user=caller, resource=res_name, account=self.sub, host=_vm_name(res_id),
                              ip=_clean_ip((ev.get('httpRequest') or {}).get('clientIpAddress') or (ev.get('claims') or {}).get('ipaddr'))),
                raw={'azure_event_id': eid, 'operation': op_val, 'status': st_val},
            ))

        self.store.mem_set('azure', 'seen', sorted(seen)[-2000:])
        self.store.mem_set('azure', 'act_seen', sorted(act_seen)[-2000:])
        self.last_poll, self.last_count = time.time(), len(out)
        return out

    # ---- raw identity activity for the Identity and Behaviour Agent. These are records, not alerts:
    #      every sign-in and control-plane call, so a baseline is built from what people actually do.
    def _call(self, url, scope, body=None, timeout=30, method=None):
        """GET, or POST JSON when a body is given (or the method named). Returns (HTTP status, parsed JSON or {})."""
        headers = {'Authorization': 'Bearer ' + self.cred.get_token(scope).token, 'Accept': 'application/json'}
        data = None
        if body is not None:
            data, headers['Content-Type'] = json.dumps(body).encode(), 'application/json'
        try:
            with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=headers, method=method), timeout=timeout) as r:
                raw = r.read()
                try:
                    return r.status, json.loads(raw) if raw.strip() else {}
                except ValueError:
                    return r.status, {}
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.load(e)
            except ValueError:
                return e.code, {}

    # ---------- identity response: the only calls here that change the directory
    def find_user(self, who):
        """The directory user for a sign-in name, mail address or object id: dict(id, upn, enabled). Raises LookupError."""
        sel = '$select=id,userPrincipalName,mail,accountEnabled,userType'
        who = str(who or '').strip()
        if not who:
            raise LookupError('No user given')
        if re.fullmatch(r'[0-9a-fA-F-]{36}', who):
            code, doc = self._call(f'https://graph.microsoft.com/v1.0/users/{who}?{sel}', GRAPH_SCOPE)
            rows = [doc] if code == 200 else []
        else:
            q = who.replace("'", "''")
            flt = urllib.parse.quote(f"userPrincipalName eq '{q}' or mail eq '{q}' or otherMails/any(m:m eq '{q}')", safe='')
            code, doc = self._call(f'https://graph.microsoft.com/v1.0/users?$filter={flt}&{sel}', GRAPH_SCOPE)
            rows = doc.get('value', []) if code == 200 else []
        if code in (401, 403):
            raise PermissionError('Microsoft Graph refused the lookup: the app needs Directory.Read.All')
        if len(rows) != 1:
            raise LookupError(f'{len(rows)} directory users match {who}' if rows else f'No directory user matches {who}')
        u = rows[0]
        return dict(id=u['id'], upn=u.get('userPrincipalName') or who, enabled=u.get('accountEnabled'))

    @staticmethod
    def _graph_error(code, doc, need):
        msg = ((doc or {}).get('error') or {}).get('message') or ''
        if code in (401, 403):
            return PermissionError(f'Microsoft Graph refused (HTTP {code}): the app needs {need}. {msg}'[:300])
        return RuntimeError(f'Microsoft Graph returned HTTP {code}. {msg}'[:300])

    def set_user_enabled(self, who, enabled):
        """Block or allow sign-in for one user. Needs the User.EnableDisableAccount.All application permission
        (and a directory role above the target's when the target is itself an administrator)."""
        u = self.find_user(who)
        code, doc = self._call(f"https://graph.microsoft.com/v1.0/users/{u['id']}", GRAPH_SCOPE, body={'accountEnabled': bool(enabled)}, method='PATCH')
        if code not in (200, 204):
            raise self._graph_error(code, doc, 'User.EnableDisableAccount.All (plus a higher directory role if the user is an administrator)')
        # The change was accepted. Reads can lag behind it for a few seconds, so confirm patiently and only
        # report a failure when the directory still disagrees after that.
        seen = None
        for attempt in range(8):
            code, doc = self._call(f"https://graph.microsoft.com/v1.0/users/{u['id']}?$select=accountEnabled", GRAPH_SCOPE)
            if code != 200:
                break                       # cannot read it back: the accepted change stands
            seen = doc.get('accountEnabled')
            if seen is bool(enabled):
                break
            time.sleep(3)
        else:
            raise RuntimeError(f"Entra accepted the change, but 25 seconds later still shows accountEnabled={seen} for {u['upn']}")
        return u

    def revoke_user_sessions(self, who):
        """Sign the user out everywhere (refresh tokens and session cookies). Needs User.RevokeSessions.All."""
        u = self.find_user(who)
        code, doc = self._call(f"https://graph.microsoft.com/v1.0/users/{u['id']}/revokeSignInSessions", GRAPH_SCOPE, body={}, method='POST')
        if code not in (200, 204):
            raise self._graph_error(code, doc, 'User.RevokeSessions.All')
        return u

    def activity_events(self, days=14):
        """Every Activity Log record of the last `days` days, all pages. Kept for 45 seconds so the alert poll and the
        behaviour feed share one download."""
        cached = getattr(self, '_act_cache', None)
        if cached and cached[1] == days and time.time() - cached[0] < 45:
            return cached[2]
        since_iso = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)).strftime('%Y-%m-%dT%H:%M:%SZ')
        flt = urllib.parse.quote(f"eventTimestamp ge '{since_iso}'", safe='')
        url = f'https://management.azure.com/subscriptions/{self.sub}/providers/microsoft.insights/eventtypes/management/values?api-version=2015-04-01&%24filter={flt}'
        vals = []
        for _ in range(100):
            status, doc = None, {}
            for attempt in range(6):          # the connection to Azure can drop for a while; one lost page must not lose the history
                try:
                    status, doc = self._call(url, ARM_SCOPE, timeout=40)
                    break
                except OSError:
                    if attempt == 5:
                        raise
                    time.sleep(4 * (attempt + 1))
            if status != 200:
                if not vals:
                    raise RuntimeError(f'Activity Log returned HTTP {status}')
                break
            vals += doc.get('value', [])
            url = doc.get('nextLink')
            if not url:
                break
        self._act_cache = (time.time(), days, vals)
        return vals

    def _workspaces(self):
        """Log Analytics workspaces in the subscription, as (name, workspace id). Looked up once an hour."""
        cached = getattr(self, '_ws_cache', None)
        if cached and time.time() - cached[0] < 3600:
            return cached[1]
        vals = self._get(f'/subscriptions/{self.sub}/providers/Microsoft.OperationalInsights/workspaces?api-version=2022-10-01').get('value', [])
        ws = [(w.get('name'), (w.get('properties') or {}).get('customerId')) for w in vals if (w.get('properties') or {}).get('customerId')]
        self._ws_cache = (time.time(), ws)
        return ws

    def _log_query(self, workspace_id, query):
        status, doc = self._call(f'https://api.loganalytics.io/v1/workspaces/{workspace_id}/query', LOGS_SCOPE, {'query': query}, timeout=60)
        if status != 200:
            raise RuntimeError(((doc.get('error') or {}).get('innererror') or doc.get('error') or {}).get('message') or f'HTTP {status}')
        tables = doc.get('tables') or [{}]
        cols = [c['name'] for c in tables[0].get('columns', [])]
        return [dict(zip(cols, row)) for row in tables[0].get('rows', [])]

    def _skip_table(self, workspace_id, table):
        """True while a workspace is known not to hold a table (asked again after an hour)."""
        return time.time() - self.__dict__.setdefault('_no_table', {}).get((workspace_id, table), 0) < 3600

    def geo(self, ips):
        """Country code for public addresses, from Traffic Analytics (NTAIpDetails) in the subscription's own workspaces.
        Nothing is sent outside Azure. Addresses Traffic Analytics has not seen stay unknown."""
        cache = self.__dict__.setdefault('_geo_cache', {})
        if len(cache) > 20000:
            cache.clear()
        need = []
        for ip in set(ips):
            try:
                if ip and ip not in cache and ipaddress.ip_address(ip).is_global:
                    need.append(str(ipaddress.ip_address(ip)))
            except ValueError:
                pass
        for start in range(0, len(need), 200):
            chunk = need[start:start + 200]
            for _, wid in self._workspaces():
                if self._skip_table(wid, 'NTAIpDetails'):
                    continue
                try:
                    rows = self._log_query(wid, 'NTAIpDetails | where TimeGenerated > ago(30d) | where Ip in ('
                                           + ','.join(f"'{ip}'" for ip in chunk) + ') | summarize arg_max(TimeGenerated, Location) by Ip')
                except Exception:
                    self._no_table[(wid, 'NTAIpDetails')] = time.time()
                    continue
                for r in rows:
                    if r.get('Location'):
                        cache[r['Ip']] = str(r['Location']).upper()
            for ip in chunk:
                cache.setdefault(ip, None)
        return {ip: cache.get(ip) for ip in ips if ip}

    def identity_events(self, since_ts):
        """Identity activity since `since_ts`, oldest first, plus the state of each source.
        Each record: id, ts, source, user, actor_type, ip, country, host, rule, action, target, target_type.
          * Azure Activity Log: who called the control plane, from which address, on which resource.
          * Windows logons: SecurityEvent 4624 in any Log Analytics workspace (interactive, network and remote desktop).
          * Entra sign-ins: Microsoft Graph auditLogs/signIns. Needs the AuditLog.Read.All application permission."""
        out, status = [], {}
        days = max(1, min(90, int((time.time() - since_ts) / 86400) + 1))     # the Activity Log keeps 90 days
        since_iso = datetime.datetime.fromtimestamp(since_ts, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

        try:
            n = 0
            for ev in self.activity_events(days):
                ts, caller, eid = _iso_ts(ev.get('eventTimestamp')), ev.get('caller'), ev.get('eventDataId') or ev.get('id')
                state = ((ev.get('status') or {}).get('value') or '').lower()
                if not ts or not caller or not eid or ts < since_ts or state in ('started', 'accepted'):
                    continue            # 'started' and 'accepted' are the same call as the record that follows them
                op = ((ev.get('operationName') or {}).get('value') or '').lower()
                rid = ev.get('resourceId') or ''
                host = _vm_name(rid)
                out.append(dict(id='act:' + eid, ts=ts, source='Azure Activity Log', user=caller, actor_type='user' if '@' in caller else 'service_acct',
                                ip=_clean_ip((ev.get('httpRequest') or {}).get('clientIpAddress') or (ev.get('claims') or {}).get('ipaddr')), country=None,
                                host=host, rule=op or 'azure.activity', action=_verb(op), target=host or (rid.split('/')[-1] if rid else None),
                                target_type='host' if host else None, resource=rid.lower() or None,
                                oid=(ev.get('claims') or {}).get('http://schemas.microsoft.com/identity/claims/objectidentifier')))
                n += 1
            status['Azure Activity Log'] = dict(ok=True, records=n)
        except Exception as e:
            status['Azure Activity Log'] = dict(ok=False, detail=f'{type(e).__name__}: {e}'[:200])

        try:
            n, held = 0, []
            for name, wid in self._workspaces():
                if self._skip_table(wid, 'SecurityEvent'):
                    continue
                try:
                    rows = self._log_query(wid, f"""SecurityEvent
| where TimeGenerated > datetime({since_iso}) and EventID == 4624 and LogonType in ({','.join(str(t) for t in LOGON_TYPES)})
| where AccountType != 'Machine' and TargetUserName !endswith '$'
| where TargetUserName !in~ ('ANONYMOUS LOGON', 'SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE', '-', '')
| where TargetDomainName !in~ ('Window Manager', 'Font Driver Host', 'NT AUTHORITY', 'NT SERVICE')
| project TimeGenerated, TargetUserName, TargetDomainName, Computer, IpAddress, LogonType, EventRecordId
| order by TimeGenerated asc
| take 5000""")
                except Exception:
                    self._no_table[(wid, 'SecurityEvent')] = time.time()
                    continue
                held.append(name)
                for r in rows:
                    ts, user, host = _iso_ts(r.get('TimeGenerated')), r.get('TargetUserName'), str(r.get('Computer') or '').split('.')[0]
                    if not ts or not user or not host:
                        continue
                    dom = r.get('TargetDomainName')
                    kind = LOGON_TYPES.get(int(r.get('LogonType') or 0), 'logon')
                    out.append(dict(id=f"win:{host}:{r.get('EventRecordId')}", ts=ts, source='Windows logons', user=f'{dom}\\{user}' if dom else user, actor_type='user',
                                    ip=_clean_ip(r.get('IpAddress')), country=None, host=host, rule=f'windows logon ({kind})',
                                    action='remote' if kind in ('remote desktop', 'network') else 'login', target=host, target_type='host'))
                    n += 1
            status['Windows logons'] = dict(ok=bool(held), records=n, detail=('workspace ' + ', '.join(held)) if held else 'No Log Analytics workspace holds SecurityEvent records')
        except Exception as e:
            status['Windows logons'] = dict(ok=False, detail=f'{type(e).__name__}: {e}'[:200])

        denied = getattr(self, '_signin_denied', 0)
        if time.time() - denied < 1800:
            status['Entra sign-ins'] = dict(ok=False, detail='Not permitted: grant the service principal the Microsoft Graph application permission AuditLog.Read.All')
        else:
            try:
                n = 0
                url = 'https://graph.microsoft.com/v1.0/auditLogs/signIns?$top=500&$filter=' + urllib.parse.quote(f'createdDateTime ge {since_iso}', safe='')
                for _ in range(10):
                    code, doc = self._call(url, GRAPH_SCOPE)
                    if code in (401, 403):
                        self._signin_denied = time.time()
                        raise PermissionError('Not permitted: grant the service principal the Microsoft Graph application permission AuditLog.Read.All')
                    if code != 200:
                        raise RuntimeError(f'Microsoft Graph returned HTTP {code}')
                    for s in doc.get('value', []):
                        ts, user = _iso_ts(s.get('createdDateTime')), s.get('userPrincipalName') or s.get('userId')
                        if not ts or not user or not s.get('id') or (s.get('status') or {}).get('errorCode'):
                            continue        # failed sign-ins are not the user's behaviour
                        device = (s.get('deviceDetail') or {}).get('displayName')
                        if device and '{PII' in device:      # Graph redacts device names it may not show
                            device = None
                        app = s.get('appDisplayName') or s.get('resourceDisplayName')
                        out.append(dict(id='entra:' + s['id'], ts=ts, source='Entra sign-ins', user=user, actor_type='user', ip=_clean_ip(s.get('ipAddress')),
                                        country=((s.get('location') or {}).get('countryOrRegion') or None), host=device or None,
                                        rule=f'entra sign-in ({app})' if app else 'entra sign-in', action='login', target=app, target_type='app'))
                        n += 1
                    url = doc.get('@odata.nextLink')
                    if not url:
                        break
                status['Entra sign-ins'] = dict(ok=True, records=n)
            except Exception as e:
                status['Entra sign-ins'] = dict(ok=False, detail=str(e)[:200])

        out.sort(key=lambda e: e['ts'])
        return out, status

    def exposures(self):
        out = []
        self.secure_score()

        # 1. Microsoft Defender for Cloud Assessments (real cloud security recommendations)
        try:
            assess = self._get(f'/subscriptions/{self.sub}/providers/Microsoft.Security/assessments?api-version=2021-06-01').get('value', [])
        except Exception:
            assess = []
        seen_assess = set()
        for a in assess:
            p = a.get('properties') or {}
            st = (p.get('status') or {}).get('code')
            if st != 'Unhealthy':
                continue
            disp = p.get('displayName') or 'Azure security recommendation'
            res_id = ((p.get('resourceDetails') or {}).get('Id') or '')
            res_name = res_id.split('/')[-1] if res_id else 'subscription'
            key = f'az:assess:{res_name}:{disp[:48]}'
            if key in seen_assess:
                continue
            seen_assess.add(key)
            meta_sev = ((p.get('metadata') or {}).get('severity') or '').lower()
            sev = meta_sev if meta_sev in ('critical', 'high', 'medium', 'low') else (
                'high' if any(w in disp.lower() for w in ('privileged', 'administrative', 'public', 'shared key', 'private link', 'mfa', 'encrypt')) else 'medium'
            )
            out.append(dict(
                key=key,
                title=f'{disp} ({res_name})',
                severity=sev,
                entities={'resource': res_name, 'account': self.sub},
                detail=f'Microsoft Defender for Cloud assessment is Unhealthy for {res_name}: {disp}.',
            ))
            if len(seen_assess) >= 40:
                break

        # 2. Network Security Groups (check inbound Allow rules on SSH/RDP/DB/all ports)
        try:
            nsgs = self._get(f'/subscriptions/{self.sub}/providers/Microsoft.Network/networkSecurityGroups?api-version=2023-09-01').get('value', [])
        except Exception:
            nsgs = []
        for nsg in nsgs:
            name = nsg.get('name', 'nsg')
            rules = (nsg.get('properties') or {}).get('securityRules', [])
            for r in rules:
                rp = r.get('properties') or {}
                if rp.get('direction') != 'Inbound' or rp.get('access') != 'Allow':
                    continue
                srcs = [rp.get('sourceAddressPrefix')] + (rp.get('sourceAddressPrefixes') or [])
                srcs = [str(s) for s in srcs if s]
                ports = [rp.get('destinationPortRange')] + (rp.get('destinationPortRanges') or [])
                ports = [str(p) for p in ports if p]
                if ports and all(p in ('80', '443') for p in ports):
                    continue
                is_any = any(s in ('*', '0.0.0.0/0', 'Internet') for s in srcs)
                is_admin_port = any(p in ('*', '22', '3389', '5985', '5986', '1433', '3306', '5432', '6379') for p in ports)
                if not is_any and not is_admin_port:
                    continue
                port_lbl = ','.join(ports) if ports else 'all'
                src_lbl = ','.join(srcs) if srcs else '*'
                out.append(dict(
                    key=f'az:nsg:{name}:{r.get("name")}:{port_lbl}',
                    title=f'Azure NSG {name} allows inbound port {port_lbl} from {src_lbl}',
                    severity='high' if (is_any or is_admin_port) else 'medium',
                    entities={'resource': name, 'account': self.sub},
                    detail=f'Inbound Allow rule "{r.get("name")}" permits traffic from {src_lbl} to port(s) {port_lbl}.',
                ))

        # 3. Azure AI / Cognitive Services endpoints (public network + local key auth)
        try:
            ais = self._get(f'/subscriptions/{self.sub}/providers/Microsoft.CognitiveServices/accounts?api-version=2023-05-01').get('value', [])
        except Exception:
            ais = []
        for ai in ais:
            name = ai.get('name', 'ai-service')
            ap = ai.get('properties') or {}
            if ap.get('publicNetworkAccess') == 'Enabled':
                out.append(dict(
                    key=f'az:ai:{name}:public_net',
                    title=f'Azure AI Foundry / Cognitive Service {name} allows public network access',
                    severity='medium',
                    entities={'resource': name, 'account': self.sub},
                    detail=f'AI endpoint {name} ({ai.get("kind", "AIServices")}) has publicNetworkAccess=Enabled; restrict via Private Link.',
                ))
            if ap.get('disableLocalAuth') is False:
                out.append(dict(
                    key=f'az:ai:{name}:local_auth',
                    title=f'Azure AI service {name} permits shared API key auth (disableLocalAuth=false)',
                    severity='medium',
                    entities={'resource': name, 'account': self.sub},
                    detail=f'Local API key authentication is enabled on {name}; enforce Entra ID RBAC instead.',
                ))

        # 4. Storage Accounts (public network / blob access / HTTP)
        try:
            accts = self._get(f'/subscriptions/{self.sub}/providers/Microsoft.Storage/storageAccounts?api-version=2023-01-01').get('value', [])
        except Exception:
            accts = []
        for sa in accts:
            name = sa.get('name', 'storage')
            sp = sa.get('properties') or {}
            if sp.get('publicNetworkAccess') == 'Enabled':
                out.append(dict(
                    key=f'az:storage:{name}:public_net',
                    title=f'Azure Storage account {name} accepts public network traffic',
                    severity='high',
                    entities={'resource': name, 'account': self.sub},
                    detail='publicNetworkAccess is Enabled; restrict to VNet rules or Private Endpoint.',
                ))
            if sp.get('allowBlobPublicAccess') is True:
                out.append(dict(
                    key=f'az:storage:{name}:public_blob',
                    title=f'Azure Storage account {name} allows public blob access',
                    severity='high',
                    entities={'resource': name, 'account': self.sub},
                    detail='allowBlobPublicAccess is enabled on this Azure storage account.',
                ))
            if sp.get('supportsHttpsTrafficOnly') is False:
                out.append(dict(
                    key=f'az:storage:{name}:http',
                    title=f'Azure Storage account {name} permits unencrypted HTTP traffic',
                    severity='medium',
                    entities={'resource': name, 'account': self.sub},
                    detail='supportsHttpsTrafficOnly is disabled on this Azure storage account.',
                ))
        return out

    def discover_assets(self):
        try:
            resources = self._get(f'/subscriptions/{self.sub}/resources?api-version=2021-04-01').get('value', [])
        except Exception:
            resources = []
        return [
            {
                'id': r.get('id', ''),
                'name': r.get('name', ''),
                'type': r.get('type', ''),
                'location': r.get('location', 'global'),
                'tags': r.get('tags') or {},
                'subscription_id': self.sub,
            }
            for r in resources
        ]
