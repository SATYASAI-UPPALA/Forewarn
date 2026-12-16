"""Cloud & SIEM log normalizer.

Detects raw cloud log envelopes and events (AWS CloudTrail, AWS GuardDuty,
Azure Defender / Entra ID / Activity Logs, GCP Cloud Audit, GitHub Audit /
Secret Scanning, Falco / Kubernetes runtime) and converts them into Forewarn's
unified alert structure for Orchestrator.ingest().
"""
import json
from datetime import datetime

SEV_MAP = {
    'critical': 'critical', 'crit': 'critical', 'emergency': 'critical', 'alert': 'critical',
    'high': 'high', 'error': 'high', 'err': 'high',
    'medium': 'medium', 'med': 'medium', 'warning': 'medium', 'warn': 'medium',
    'low': 'low', 'info': 'low', 'informational': 'low', 'notice': 'low',
}

CLOUDTRAIL_HIGH = {
    'StopLogging', 'DeleteTrail', 'UpdateTrail', 'PutEventSelectors',
    'CreateAccessKey', 'AttachUserPolicy', 'AttachRolePolicy', 'PutUserPolicy',
    'CreateLoginProfile', 'UpdateLoginProfile', 'AuthorizeSecurityGroupIngress',
    'PutBucketPolicy', 'PutBucketAcl', 'DeleteBucketPublicAccessBlock',
    'DisableKey', 'ScheduleKeyDeletion', 'CreateUser', 'AddUserToGroup',
}
CLOUDTRAIL_MED = {
    'ConsoleLogin', 'AssumeRole', 'GetSecretValue', 'ListSecrets',
    'RunInstances', 'CreateSecurityGroup', 'ModifyInstanceAttribute',
    'ListBuckets', 'GetObject', 'CreateFunction20150331',
}


def _sev_num(n):
    try:
        n = float(n)
    except (TypeError, ValueError):
        return 'medium'
    return 'critical' if n >= 9 else 'high' if n >= 7 else 'medium' if n >= 4 else 'low'


def _sev_str(val, default='medium'):
    if isinstance(val, (int, float)):
        return _sev_num(val)
    return SEV_MAP.get(str(val or '').strip().lower(), default)


def _ts(val):
    if not val:
        return None
    if isinstance(val, (int, float)):
        return float(val) / 1000.0 if val > 1e12 else float(val)
    if isinstance(val, str):
        try:
            return datetime.fromisoformat(val.replace('Z', '+00:00')).timestamp()
        except ValueError:
            return None
    return None


def _clean_entities(d):
    allowed = ('user', 'host', 'ip', 'resource', 'account', 'country', 'domain')
    out = {}
    for k in allowed:
        v = d.get(k)
        if v not in (None, '', [], {}):
            out[k] = str(v)[:200]
    return out


def _from_cloudtrail(ev):
    name = ev.get('eventName', 'CloudTrailEvent')
    src = ev.get('eventSource', 'aws.cloudtrail')
    uid = ev.get('userIdentity') or {}
    user = uid.get('userName') or (uid.get('sessionContext', {}).get('sessionIssuer', {}) or {}).get('userName') or uid.get('principalId') or uid.get('arn')
    req = ev.get('requestParameters') or {}
    res = req.get('bucketName') or req.get('groupId') or req.get('roleName') or req.get('userName') or req.get('secretId')
    err = ev.get('errorCode') or ev.get('errorMessage')
    if name in CLOUDTRAIL_HIGH:
        sev = 'high' if not err else 'medium'
    elif name == 'ConsoleLogin' and ((ev.get('responseElements') or {}).get('ConsoleLogin') == 'Failure' or err):
        sev = 'high'
    elif name in CLOUDTRAIL_MED or err:
        sev = 'medium'
    else:
        sev = 'low'
    cat = 'identity' if any(k in src for k in ('iam', 'sts', 'signin', 'sso')) else 'data' if 's3' in src or 'secretsmanager' in src else 'cloud'
    title = f"AWS {name}" + (f" failed ({err})" if err else '') + (f" by {user}" if user else '')
    desc = f"CloudTrail {src} -> {name} in {ev.get('awsRegion', 'unknown region')} from {ev.get('sourceIPAddress', 'unknown IP')}."
    if err:
        desc += f" Error: {err}."
    return {
        'source': 'AWS CloudTrail',
        'rule': f'CloudTrail:{name}',
        'severity': sev,
        'category': cat,
        'title': title[:300],
        'description': desc[:4000],
        'ts': _ts(ev.get('eventTime')),
        'entities': _clean_entities({
            'user': user,
            'ip': ev.get('sourceIPAddress'),
            'resource': res,
            'account': ev.get('recipientAccountId') or uid.get('accountId'),
            'host': req.get('instanceId'),
        }),
        'raw': {'format': 'aws-cloudtrail', 'eventID': ev.get('eventID'), 'eventSource': src, 'awsRegion': ev.get('awsRegion')},
    }


def _from_guardduty(f):
    res = f.get('Resource') or {}
    act = (f.get('Service') or {}).get('Action') or {}
    ip = ((act.get('NetworkConnectionAction') or {}).get('RemoteIpDetails') or (act.get('AwsApiCallAction') or {}).get('RemoteIpDetails') or {}).get('IpAddressV4')
    country = (((act.get('NetworkConnectionAction') or {}).get('RemoteIpDetails') or (act.get('AwsApiCallAction') or {}).get('RemoteIpDetails') or {}).get('Country') or {}).get('CountryName')
    t = f.get('Type', 'GuardDutyFinding')
    cat = 'identity' if 'IAMUser' in t else 'workload' if ('EC2' in t or 'Runtime' in t or 'Kubernetes' in t) else 'cloud'
    return {
        'source': 'AWS GuardDuty',
        'rule': t,
        'severity': _sev_num(f.get('Severity', 5)),
        'category': cat,
        'title': f.get('Title') or t,
        'description': f.get('Description', ''),
        'ts': _ts(f.get('UpdatedAt') or f.get('CreatedAt')),
        'entities': _clean_entities({
            'host': (res.get('InstanceDetails') or {}).get('InstanceId'),
            'user': (res.get('AccessKeyDetails') or {}).get('UserName'),
            'resource': ((res.get('S3BucketDetails') or [{}])[0]).get('Name'),
            'account': f.get('AccountId'),
            'ip': ip,
            'country': country,
        }),
        'raw': {'format': 'aws-guardduty', 'guardduty_id': f.get('Id'), 'region': f.get('Region')},
    }


def _from_azure(ev):
    props = ev.get('properties') or {}
    if 'alertDisplayName' in props or 'alertType' in props:
        return {
            'source': 'Microsoft Defender for Cloud',
            'rule': props.get('alertType') or 'DefenderAlert',
            'severity': _sev_str(props.get('severity'), 'medium'),
            'category': 'cloud',
            'title': props.get('alertDisplayName') or props.get('alertType') or 'Azure Defender alert',
            'description': props.get('description', ''),
            'ts': _ts(props.get('timeGeneratedUtc')),
            'entities': _clean_entities({
                'resource': props.get('compromisedEntity'),
                'account': ev.get('subscriptionId'),
            }),
            'raw': {'format': 'azure-defender', 'id': ev.get('id') or ev.get('name')},
        }
    op = ev.get('operationName')
    if isinstance(op, dict):
        op = op.get('localizedValue') or op.get('value')
    user = ev.get('userPrincipalName') or ev.get('caller') or (props.get('initiatedBy') or {}).get('user', {}).get('userPrincipalName')
    ip = ev.get('ipAddress') or ev.get('callerIpAddress') or (ev.get('httpRequest') or {}).get('clientIpAddress')
    loc = ev.get('location') or {}
    cat = 'identity' if (ev.get('userPrincipalName') or 'signIn' in str(op).lower() or 'role' in str(op).lower()) else 'cloud'
    sev = _sev_str(ev.get('level') or ev.get('riskLevelDuringSignIn') or props.get('riskLevel'), 'medium')
    return {
        'source': 'Azure / Entra ID',
        'rule': str(op or ev.get('category') or 'AzureActivity'),
        'severity': sev,
        'category': cat,
        'title': f"Azure {op or 'activity'}" + (f" for {user}" if user else ''),
        'description': props.get('statusReason') or ev.get('resultDescription') or json.dumps(props)[:600],
        'ts': _ts(ev.get('eventTimestamp') or ev.get('createdDateTime') or ev.get('time')),
        'entities': _clean_entities({
            'user': user,
            'ip': ip,
            'country': loc.get('countryOrRegion') if isinstance(loc, dict) else None,
            'resource': ev.get('resourceId') or ev.get('appDisplayName'),
            'account': ev.get('subscriptionId') or ev.get('tenantId'),
        }),
        'raw': {'format': 'azure-activity', 'correlationId': ev.get('correlationId')},
    }


def _from_gcp(ev):
    pp = ev.get('protoPayload') or {}
    auth = pp.get('authenticationInfo') or {}
    meta = pp.get('requestMetadata') or {}
    method = pp.get('methodName', 'GcpAuditEvent')
    user = auth.get('principalEmail')
    ip = meta.get('callerIp')
    res = (ev.get('resource') or {}).get('labels') or {}
    cat = 'identity' if 'iam' in method.lower() else 'data' if 'storage' in method.lower() or 'secret' in method.lower() else 'cloud'
    return {
        'source': 'GCP Cloud Audit',
        'rule': method,
        'severity': _sev_str(ev.get('severity'), 'medium'),
        'category': cat,
        'title': f"GCP {method}" + (f" by {user}" if user else ''),
        'description': f"Service {pp.get('serviceName', 'gcp')} resource {pp.get('resourceName', '')}".strip(),
        'ts': _ts(ev.get('timestamp') or ev.get('receiveTimestamp')),
        'entities': _clean_entities({
            'user': user,
            'ip': ip,
            'resource': pp.get('resourceName') or res.get('bucket_name'),
            'account': res.get('project_id'),
        }),
        'raw': {'format': 'gcp-audit', 'insertId': ev.get('insertId')},
    }


def _from_github(ev):
    act = ev.get('action', 'github.audit')
    actor = ev.get('actor')
    repo = ev.get('repo') or ev.get('repository')
    high = any(k in act for k in ('secret', 'branch_protection', 'protected_branch', 'ssh_key', 'token', 'org.add_member'))
    return {
        'source': 'GitHub Audit Log',
        'rule': act,
        'severity': 'high' if high else 'medium',
        'category': 'identity' if 'org.' in act or 'team.' in act else 'cloud',
        'title': f"GitHub {act}" + (f" on {repo}" if repo else '') + (f" by {actor}" if actor else ''),
        'description': ev.get('message') or f"Actor {actor or 'unknown'} performed {act}" + (f" in {repo}" if repo else ''),
        'ts': _ts(ev.get('@timestamp') or ev.get('created_at')),
        'entities': _clean_entities({
            'user': actor,
            'resource': repo,
            'ip': ev.get('actor_ip'),
            'country': (ev.get('actor_location') or {}).get('country_code'),
            'account': ev.get('org'),
        }),
        'raw': {'format': 'github-audit', 'document_id': ev.get('_document_id')},
    }


def _from_falco(ev):
    flds = ev.get('output_fields') or {}
    rule = ev.get('rule', 'Falco runtime alert')
    return {
        'source': 'Falco Runtime',
        'rule': rule,
        'severity': _sev_str(ev.get('priority'), 'high'),
        'category': 'workload',
        'title': f"{rule}" + (f" on {flds.get('k8s.pod.name') or ev.get('hostname')}" if (flds.get('k8s.pod.name') or ev.get('hostname')) else ''),
        'description': ev.get('output', ''),
        'ts': _ts(ev.get('time')),
        'entities': _clean_entities({
            'host': ev.get('hostname') or flds.get('k8s.pod.name') or flds.get('container.name'),
            'user': flds.get('user.name'),
            'ip': flds.get('fd.rip') or flds.get('fd.sip'),
            'resource': flds.get('fd.name') or flds.get('proc.cmdline'),
        }),
        'raw': {'format': 'falco', 'uuid': ev.get('uuid')},
    }


def detect_format(item):
    if not isinstance(item, dict):
        return 'unknown'
    if 'eventName' in item and 'eventSource' in item:
        return 'aws-cloudtrail'
    if 'SchemaVersion' in item and 'Type' in item and 'Service' in item:
        return 'aws-guardduty'
    if 'protoPayload' in item:
        return 'gcp-audit'
    if 'operationName' in item or ('properties' in item and ('alertDisplayName' in item['properties'] or 'alertType' in item['properties'])) or 'userPrincipalName' in item:
        return 'azure'
    if 'output_fields' in item or ('priority' in item and 'output' in item and 'rule' in item):
        return 'falco'
    if 'action' in item and ('actor' in item or 'repo' in item or '@timestamp' in item) and 'title' not in item:
        return 'github-audit'
    return 'native'


def normalize_event(item):
    """Normalize a single cloud log / alert dict into Orchestrator.ingest() format.
    Returns (normalized_dict, format_name).
    """
    fmt = detect_format(item)
    if fmt == 'aws-cloudtrail':
        return _from_cloudtrail(item), fmt
    if fmt == 'aws-guardduty':
        return _from_guardduty(item), fmt
    if fmt == 'azure':
        return _from_azure(item), fmt
    if fmt == 'gcp-audit':
        return _from_gcp(item), fmt
    if fmt == 'github-audit':
        return _from_github(item), fmt
    if fmt == 'falco':
        return _from_falco(item), fmt
    if isinstance(item, dict) and str(item.get('title', '')).strip():
        out = dict(item)
        if 'severity' in out:
            out['severity'] = _sev_str(out['severity'], 'medium')
        if 'ts' in out and not isinstance(out['ts'], (int, float)):
            t = _ts(out['ts'])
            if t:
                out['ts'] = t
        return out, 'native'
    raise ValueError('Unrecognized log entry: include a title or standard CloudTrail / GuardDuty / Azure / GCP / GitHub / Falco fields')


def normalize_batch(payload):
    """Accept a single event dict, a list of events, {'Records': [...]} (CloudTrail),
    {'value': [...]} (Azure), or a raw JSON/NDJSON string.
    Returns (list_of_alert_dicts, list_of_formats_detected).
    """
    if isinstance(payload, str):
        text = payload.strip()
        if not text:
            return [], []
        try:
            payload = json.loads(text)
        except ValueError:
            items = [json.loads(line) for line in text.splitlines() if line.strip()]
            payload = items

    if isinstance(payload, dict):
        if isinstance(payload.get('Records'), list):
            items = payload['Records']
        elif isinstance(payload.get('value'), list):
            items = payload['value']
        elif isinstance(payload.get('events'), list):
            items = payload['events']
        else:
            items = [payload]
    elif isinstance(payload, list):
        items = payload
    else:
        raise ValueError('Payload must be a JSON object, array, or NDJSON text')

    alerts, fmts = [], []
    for item in items:
        norm, fmt = normalize_event(item)
        alerts.append(norm)
        if fmt not in fmts:
            fmts.append(fmt)
    return alerts, fmts
