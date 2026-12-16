"""Read-only cloud connectors. They use the standard credential chains; this service never stores a key.

NOT YET TESTED AGAINST A LIVE ACCOUNT. No AWS or Azure credentials were available when this was written.
Treat both as a first draft to verify in a test account before relying on them.

AWS needs:   pip install boto3            and credentials from the normal chain (role, SSO, env).
Azure needs: pip install azure-identity   and "azure": {"enabled": true, "subscription_id": "..."} in config.json.
"""
import json
import time
import urllib.request

from .normalizer import normalize_event

SEV = lambda n: 'critical' if n >= 9 else 'high' if n >= 7 else 'medium' if n >= 4 else 'low'


class Connector:
    name = 'cloud'

    def __init__(self, cfg, store):
        self.cfg, self.store, self.connected, self.detail = cfg, store, False, 'Not configured'
        self.last_poll, self.last_count = None, 0
        try:
            self.connect()
        except Exception as e:
            self.detail = f'{type(e).__name__}: {e}'

    def connect(self): ...
    def poll(self): return []          # new alerts, as dicts for Orchestrator.ingest
    def exposures(self): return []     # public exposure findings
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
        self._get(f'/subscriptions/{self.sub}?api-version=2022-12-01')
        self.connected, self.detail = True, f'Subscription {self.sub}'

    def _get(self, path):
        token = self.cred.get_token('https://management.azure.com/.default').token
        req = urllib.request.Request('https://management.azure.com' + path, headers={'Authorization': 'Bearer ' + token})
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)

    def poll(self):
        seen, out = set(self.store.mem_get('azure', 'seen', [])), []
        for al in self._get(f'/subscriptions/{self.sub}/providers/Microsoft.Security/alerts?api-version=2022-01-01').get('value', []):
            p = al.get('properties', {})
            if al['name'] in seen or p.get('status') != 'Active':
                continue
            seen.add(al['name'])
            out.append(dict(source='Microsoft Defender for Cloud', rule=p.get('alertType', ''), title=p.get('alertDisplayName', ''), description=p.get('description', ''),
                            severity={'High': 'high', 'Medium': 'medium', 'Low': 'low'}.get(p.get('severity'), 'low'), category='cloud',
                            entities=dict(resource=p.get('compromisedEntity'), account=self.sub), raw={'defender_id': al['name']}))
        self.store.mem_set('azure', 'seen', sorted(seen)[-2000:])
        self.last_poll, self.last_count = time.time(), len(out)
        return out
