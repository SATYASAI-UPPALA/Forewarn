"""Send a set of TEST alerts to a running backend, to see the agents work end to end.

Everything here is test data: hosts are named *-test-*, users are test.user*, and addresses are
from the reserved documentation ranges. Usage:  python tools/send_test_alerts.py [http://127.0.0.1:8787]
"""
import json
import os
import sys
import time
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else 'http://127.0.0.1:8787'


def post(path, body):
    headers = {'Content-Type': 'application/json'}
    if os.environ.get('SOC_API_TOKEN'):
        headers['Authorization'] = 'Bearer ' + os.environ['SOC_API_TOKEN']
    req = urllib.request.Request(BASE + path, json.dumps(body).encode(), headers)
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.load(r)


now = time.time()
print('decoy     ', post('/api/decoys', {'name': 'svc-backup-admin-decoy'}))
print('window    ', post('/api/change-windows', {'target': 'db-test-01', 'start': now - 3600, 'end': now + 3600, 'ref': 'CHG-TEST-1'}))
print('inventory ', post('/api/inventory', {'asset': 'web-test-01', 'vendor': 'Apache', 'product': 'Log4j2', 'cves': ['CVE-2021-44228'], 'internet_facing': True}))

alerts = [
    # infrastructure alert inside a change window: the validation agent should call it expected
    dict(source='Monitoring', rule='High CPU', category='infra', severity='medium', title='CPU above 95% on db-test-01', entities={'host': 'db-test-01'}),
    # infrastructure alert with no change window: real, but low value
    dict(source='Monitoring', rule='Disk nearly full', category='infra', severity='low', title='Disk 91% full on app-test-02', entities={'host': 'app-test-02'}),
]
# the same harmless scanner alert seven times: the False Positive Agent should learn it and start suppressing
alerts += [dict(source='Network sensor', rule='Port scan', category='network', severity='low', title='Port scan from scanner-test-01',
                description='Connection attempts to many ports on the application subnet.', entities={'host': 'scanner-test-01'}) for _ in range(7)]
# a password spray: one address, six users
alerts += [dict(source='Identity provider', rule='Multiple failed sign-ins', category='identity', severity='medium',
                title=f'Failed sign-ins for test.user{i} from 198.51.100.23', description='Two failed sign-ins inside ten minutes.',
                entities={'user': f'test.user{i}', 'ip': '198.51.100.23', 'country': 'Unknown'}) for i in range(1, 7)]
# a decoy credential is used: hostile by definition
alerts += [dict(source='Runtime sensor', rule='Credential file read', category='workload', severity='high', title='Credential used from app-test-07',
                description='Process on app-test-07 authenticated with svc-backup-admin-decoy.', entities={'host': 'app-test-07', 'ip': '203.0.113.77'})]

for a in alerts:
    print('alert     ', post('/api/alerts', a)['accepted'][0], a['title'])
    time.sleep(0.4)   # one at a time, as a real feed would deliver them
