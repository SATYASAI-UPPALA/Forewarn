"""AWS EventBridge & S3 CloudTrail -> Forewarn SOC Forwarder (Python stdlib only).

Deploy as an AWS Lambda function triggered by:
  1. Amazon EventBridge (GuardDuty findings, Security Hub findings, CloudTrail API calls)
  2. S3 ObjectCreated events on a CloudTrail log bucket (gzip JSON Records)

Environment variables:
  FOREWARN_URL        e.g. https://soc.example.internal/api/logs/ingest
  FOREWARN_API_TOKEN  optional Bearer token (matches SOC_API_TOKEN)
"""
import gzip
import json
import os
import urllib.request

FOREWARN_URL = os.environ.get('FOREWARN_URL', 'http://127.0.0.1:8787/api/logs/ingest')
FOREWARN_TOKEN = os.environ.get('FOREWARN_API_TOKEN', '')

# Drop read-only noise at the edge so the SOC only sees security-relevant actions
HIGH_SIGNAL_CT_PREFIXES = (
    'StopLogging', 'DeleteTrail', 'UpdateTrail', 'PutEventSelectors',
    'CreateAccessKey', 'DeleteAccessKey', 'UpdateAccessKey',
    'Attach', 'Detach', 'PutUserPolicy', 'PutRolePolicy', 'CreateUser', 'CreateLoginProfile',
    'AuthorizeSecurityGroup', 'RevokeSecurityGroup', 'PutBucketPolicy', 'PutBucketAcl',
    'DeleteBucketPublicAccessBlock', 'ScheduleKeyDeletion', 'DisableKey',
    'ConsoleLogin', 'AssumeRole', 'GetSecretValue',
)


def _is_high_signal(record):
    name = record.get('eventName', '')
    if not name:
        return True  # GuardDuty / Security Hub / non-CloudTrail finding
    if record.get('errorCode'):
        return True
    return any(name.startswith(p) for p in HIGH_SIGNAL_CT_PREFIXES)


def _post_batch(items):
    if not items:
        return {'accepted': [], 'normalized_count': 0}
    headers = {'Content-Type': 'application/json'}
    if FOREWARN_TOKEN:
        headers['Authorization'] = f'Bearer {FOREWARN_TOKEN}'
    # Chunk at 250 to stay well under the 500-item / 2MB backend limit
    total = 0
    for i in range(0, len(items), 250):
        chunk = items[i:i + 250]
        req = urllib.request.Request(FOREWARN_URL, json.dumps(chunk).encode('utf-8'), headers)
        with urllib.request.urlopen(req, timeout=15) as resp:
            res = json.loads(resp.read().decode('utf-8'))
            total += int(res.get('normalized_count', len(chunk)))
    return {'forwarded': total}


def _extract_from_s3(records):
    import boto3
    s3 = boto3.client('s3')
    out = []
    for rec in records:
        bucket = rec['s3']['bucket']['name']
        key = urllib.request.unquote(rec['s3']['object']['key'].replace('+', ' '))
        body = s3.get_object(Bucket=bucket, Key=key)['Body'].read()
        if key.endswith('.gz'):
            body = gzip.decompress(body)
        data = json.loads(body.decode('utf-8'))
        for ev in data.get('Records', []):
            if _is_high_signal(ev):
                out.append(ev)
    return out


def lambda_handler(event, context):
    items = []
    if isinstance(event, dict) and 'Records' in event:
        recs = event['Records']
        if recs and 's3' in recs[0]:
            items.extend(_extract_from_s3(recs))
        else:
            items.extend([r for r in recs if _is_high_signal(r)])
    elif isinstance(event, dict) and 'detail' in event:
        # EventBridge envelope: unwrap detail (GuardDuty finding or CloudTrail event)
        detail = event['detail']
        if event.get('source') == 'aws.securityhub' and isinstance(detail.get('findings'), list):
            for f in detail['findings']:
                items.append({
                    'source': 'AWS Security Hub',
                    'rule': f.get('GeneratorId', 'SecurityHub'),
                    'severity': (f.get('Severity') or {}).get('Label', 'MEDIUM').lower(),
                    'category': 'cloud',
                    'title': f.get('Title', 'Security Hub Finding'),
                    'description': f.get('Description', ''),
                    'entities': {'account': f.get('AwsAccountId'), 'resource': ((f.get('Resources') or [{}])[0]).get('Id')},
                    'raw': {'securityhub_id': f.get('Id')},
                })
        elif _is_high_signal(detail):
            items.append(detail)
    elif isinstance(event, list):
        items.extend([r for r in event if _is_high_signal(r)])

    return _post_batch(items)
