"""Demo estate: fictional assets, identities and traffic, shaped like the real sources they stand in for.

Ground truth (ASSETS) is never shown directly. The SOC only learns about assets through SOURCES, each of
which sees part of the estate with its own identifiers (a CMDB name, an AWS instance id, an IP in a flow log),
so the Asset Discovery Agent has to correlate them, just as it would with real connectors.

CVE identifiers, products and CVSS scores below are real public data. KEV status is checked against the live
CISA catalogue when the Threat Intelligence Agent has downloaded it; otherwise the snapshot value here is used.
EPSS values are a rounded demo snapshot unless FIRST.org can be reached.
"""

# ---------------------------------------------------------------- ground truth
ASSETS = {
    'vpn-gw-01': dict(env='VPN', type='gateway', label='VPN gateway', public=True, owner='network-team', ip='10.0.0.10', cloud_id=None),
    'www-public': dict(env='Public URL', type='endpoint', label='Public URL', public=True, owner='web-team', ip='10.0.1.5', cloud_id=None),
    'payments-api': dict(env='Public URL', type='app', label='Payments API (protected)', public=True, owner='payments-team', ip='10.0.1.20', cloud_id=None, protected=True),
    'office-ws-01': dict(env='CSP Office', type='host', owner='it', ip='10.20.0.31'),
    'office-ws-02': dict(env='CSP Office', type='host', owner='it', ip='10.20.0.32'),
    'office-ws-03': dict(env='CSP Office', type='host', owner='it', ip='10.20.0.33'),
    'ad-dc-01': dict(env='CSP Office', type='host', label='Domain controller', critical=True, owner='it', ip='10.20.0.5'),
    'finance-share': dict(env='CSP Office', type='data', owner='finance', ip='10.20.0.40'),
    'erp-app': dict(env='CSP Office', type='app', label='ERP (SAP)', owner='finance', ip='10.20.0.50'),
    'beh-web-01': dict(env='BEH (AWS)', type='host', public=True, owner='web-team', ip='10.40.1.10', cloud_id='i-0a1b2c3d4e5f60001'),
    'beh-app-01': dict(env='BEH (AWS)', type='host', owner='payments-team', ip='10.40.2.10', cloud_id='i-0a1b2c3d4e5f60002'),
    'beh-db-01': dict(env='BEH (AWS)', type='data', label='Payments database', critical=True, owner='payments-team', ip='10.40.3.10', cloud_id='db-BEHPAYMENTS01'),
    'beh-customer-data': dict(env='BEH (AWS)', type='data', label='S3: customer data', critical=True, owner='payments-team', cloud_id='arn:aws:s3:::beh-customer-data'),
    'beh-admin-role': dict(env='BEH (AWS)', type='role', label='IAM role: beh-admin', owner='cloud-team', cloud_id='arn:aws:iam::111122223333:role/beh-admin'),
    'chaos-k8s-01': dict(env='CHAOS GAME DAY (AWS)', type='host', owner='sre', ip='10.50.1.10', cloud_id='i-0c4a05000000k8s01'),
    'chaos-jump-01': dict(env='CHAOS GAME DAY (AWS)', type='host', label='Jump host (RDP open, no owner)', public=True, owner=None, ip='10.50.9.14', cloud_id='i-0c4a05000000jump1'),
    'upg-vm-01': dict(env='UPG (Azure)', type='host', owner='upg-team', ip='10.60.1.10', cloud_id='/subscriptions/demo/resourceGroups/upg/providers/Microsoft.Compute/virtualMachines/upg-vm-01'),
    'upg-sql-01': dict(env='UPG (Azure)', type='data', label='Azure SQL', critical=True, owner='upg-team', cloud_id='/subscriptions/demo/resourceGroups/upg/providers/Microsoft.Sql/servers/upg-sql-01'),
    'upg-keyvault': dict(env='UPG (Azure)', type='data', label='Key Vault', critical=True, owner='upg-team', cloud_id='/subscriptions/demo/resourceGroups/upg/providers/Microsoft.KeyVault/vaults/upg-keyvault'),
    'ci-runner-01': dict(env='DevOps MCP', type='host', owner='devops', ip='10.70.1.10'),
    'devops-mcp-01': dict(env='DevOps MCP', type='app', label='DevOps MCP (deploy tools)', critical=True, owner='devops', ip='10.70.1.20'),
}

STRUCTURE = [   # reachability and privilege, as read from security groups, NSGs and IAM
    ('vpn-gw-01', 'CAN_REACH', 'office-ws-01'), ('vpn-gw-01', 'CAN_REACH', 'office-ws-02'), ('vpn-gw-01', 'CAN_REACH', 'office-ws-03'),
    ('vpn-gw-01', 'CAN_REACH', 'chaos-jump-01'), ('vpn-gw-01', 'CAN_REACH', 'erp-app'), ('www-public', 'HOSTS', 'beh-web-01'),
    ('www-public', 'HOSTS', 'payments-api'), ('payments-api', 'CONNECTS_TO', 'beh-db-01'), ('beh-web-01', 'CAN_REACH', 'beh-app-01'),
    ('beh-app-01', 'CONNECTS_TO', 'beh-db-01'), ('chaos-jump-01', 'CAN_REACH', 'beh-app-01'), ('chaos-jump-01', 'CAN_REACH', 'chaos-k8s-01'),
    ('beh-admin-role', 'PRIVILEGE_ON', 'beh-db-01'), ('beh-admin-role', 'PRIVILEGE_ON', 'beh-customer-data'), ('chaos-jump-01', 'CAN_ASSUME', 'beh-admin-role'),
    ('office-ws-01', 'CAN_REACH', 'ad-dc-01'), ('office-ws-02', 'CAN_REACH', 'finance-share'), ('office-ws-03', 'CAN_REACH', 'finance-share'),
    ('upg-vm-01', 'CONNECTS_TO', 'upg-sql-01'), ('upg-vm-01', 'CAN_REACH', 'upg-keyvault'), ('ci-runner-01', 'DEPLOYS_TO', 'beh-app-01'),
    ('devops-mcp-01', 'DEPLOYS_TO', 'ci-runner-01'), ('erp-app', 'STORES', 'finance-share'), ('chaos-k8s-01', 'CAN_REACH', 'upg-vm-01'),
]

# ---------------------------------------------------------------- vulnerabilities (real CVEs)
VULN_DB = {
    'CVE-2025-0282': dict(product='Ivanti Connect Secure', name='Stack-based buffer overflow (pre-auth RCE)', cvss=9.0, kev=True, epss=0.92, port=443, fix='Upgrade to 22.7R2.5'),
    'CVE-2025-24813': dict(product='Apache Tomcat', name='Partial PUT path equivalence (RCE)', cvss=9.8, kev=True, epss=0.90, port=8080, fix='Upgrade to 9.0.99'),
    'CVE-2019-0708': dict(product='Remote Desktop Services', name='BlueKeep (pre-auth RCE)', cvss=9.8, kev=True, epss=0.94, port=3389, fix='Apply KB4499175 or disable RDP'),
    'CVE-2024-23897': dict(product='Jenkins', name='CLI arbitrary file read', cvss=9.8, kev=True, epss=0.94, port=8080, fix='Upgrade to 2.442'),
    'CVE-2024-6387': dict(product='OpenSSH', name='regreSSHion (signal handler race, RCE)', cvss=8.1, kev=False, epss=0.40, port=22, fix='Upgrade to 9.8p1'),
    'CVE-2025-31324': dict(product='SAP NetWeaver Visual Composer', name='Missing authorization (file upload)', cvss=10.0, kev=True, epss=0.90, port=50000, fix='Apply SAP Security Note 3594142'),
    'CVE-2020-1472': dict(product='Windows Netlogon', name='Zerologon', cvss=10.0, kev=True, epss=0.94, port=445, fix='Patched (August 2020 update)'),
}
SOFTWARE = {   # what scanners and EDR report per asset: (product, version, port, cves, patched cves)
    'vpn-gw-01': [('Ivanti Connect Secure', '22.7R2.3', 443, ['CVE-2025-0282'], [])],
    'beh-web-01': [('Apache Tomcat', '9.0.97', 8080, ['CVE-2025-24813'], []), ('OpenSSH', '9.9p1', 22, [], [])],
    'chaos-jump-01': [('Windows Server 2008 R2 (RDS)', '6.1.7601', 3389, ['CVE-2019-0708'], [])],
    'ci-runner-01': [('Jenkins', '2.440', 8080, ['CVE-2024-23897'], [])],
    'upg-vm-01': [('OpenSSH', '9.6p1', 22, ['CVE-2024-6387'], [])],
    'erp-app': [('SAP NetWeaver', '7.50', 50000, ['CVE-2025-31324'], [])],
    'ad-dc-01': [('Windows Server 2019', '10.0.17763', 445, [], ['CVE-2020-1472'])],
    'beh-db-01': [('PostgreSQL', '15.8', 5432, [], [])],
    'beh-app-01': [('OpenJDK service', '21.0.4', 8080, [], []), ('OpenSSH', '9.9p1', 22, [], [])],
}

# ---------------------------------------------------------------- discovery sources (each sees part of the estate)
def _src(names, **extra):
    return [dict(name=n, **{k: (v(n) if callable(v) else v) for k, v in extra.items()}) for n in names]


CMDB = [n for n in ASSETS if n not in ('chaos-jump-01',)]          # the jump host was never registered
EDR = ['office-ws-01', 'office-ws-02', 'office-ws-03', 'ad-dc-01', 'beh-web-01', 'beh-app-01', 'upg-vm-01', 'devops-mcp-01', 'erp-app']
SOURCES = [
    dict(name='CMDB (ServiceNow export)', kind='cmdb', records=[dict(name=n, owner=ASSETS[n].get('owner'), critical=ASSETS[n].get('critical', False), in_cmdb=True) for n in CMDB]
         + [dict(name='old-ftp-01', owner='it', in_cmdb=True, env='CSP Office', type='host', note='retired in 2024?')]),
    dict(name='AWS (EC2, IAM, S3, RDS APIs)', kind='cloud', records=[dict(cloud_id=a['cloud_id'], name=n, ip=a.get('ip'), public=a.get('public', False))
                                                                    for n, a in ASSETS.items() if 'AWS' in a['env']]),
    dict(name='Azure Resource Graph', kind='cloud', records=[dict(cloud_id=a['cloud_id'], name=n, ip=a.get('ip')) for n, a in ASSETS.items() if 'Azure' in a['env']]),
    dict(name='Entra ID / Active Directory', kind='identity', records=[dict(name=n, ad_object=True) for n in ('office-ws-01', 'office-ws-02', 'office-ws-03', 'ad-dc-01', 'erp-app')]),
    dict(name='EDR (endpoint agents)', kind='edr', records=[dict(name=n, edr=True) for n in EDR]),
    dict(name='DNS / DHCP', kind='dns', records=[dict(name=n, ip=a['ip']) for n, a in ASSETS.items() if a.get('ip')]),
    dict(name='VPC / NSG flow logs', kind='flow', records=[dict(ip=a['ip']) for a in ASSETS.values() if a.get('ip')] + [dict(ip='10.50.9.77', note='talks to chaos-jump-01 on 3389')]),
    dict(name='Vulnerability scanner (authenticated)', kind='scanner', records=[dict(ip=ASSETS[n]['ip'], software=s) for n, s in SOFTWARE.items() if ASSETS[n].get('ip')]),
    dict(name='External attack-surface scan', kind='easm', records=[dict(name='vpn-gw-01', open_ports=[443]), dict(name='www-public', open_ports=[443]),
                                                                    dict(name='payments-api', open_ports=[443]), dict(name='beh-web-01', open_ports=[8080]),
                                                                    dict(name='chaos-jump-01', open_ports=[3389])]),
]

# ---------------------------------------------------------------- identities: privileged first (all fictional)
USERS = {
    'k.osei': dict(group='it-admin', country='GB', ip='10.30.0.22', device='PAW-IT-022',
                   acts=[('login', 'vpn-gw-01'), ('remote', 'ad-dc-01'), ('remote', 'upg-vm-01'), ('access', 'beh-web-01')],
                   profile=dict(role='IT administrator (Domain Admins)', department='IT', technical='admin', skills=['RDP', 'PowerShell', 'Active Directory', 'Azure'],
                                tenure_days=1600, status='active', privilege='admin', device='PAW-IT-022', paw='PAW-IT-022', access='standing', mfa='FIDO2 key',
                                phish_rate=0.0, manager='cio')),
    'r.iyer': dict(group='cloud-admin', country='IN', ip='10.30.0.25', device='PAW-CLD-025',
                   acts=[('login', 'vpn-gw-01'), ('access', 'beh-app-01'), ('assume_role', 'beh-admin-role'), ('access', 'beh-db-01')],
                   profile=dict(role='Cloud administrator (AWS BEH)', department='Cloud', technical='admin', skills=['AWS IAM', 'Terraform', 'RDS'],
                                tenure_days=740, status='active', privilege='admin', device='PAW-CLD-025', paw='PAW-CLD-025', access='JIT (PIM, 1 h)', mfa='FIDO2 key',
                                phish_rate=0.0, manager='cto')),
    'm.chen': dict(group='devops', country='SG', ip='10.30.0.21', device='LT-ENG-021',
                   acts=[('login', 'vpn-gw-01'), ('access', 'ci-runner-01'), ('access', 'devops-mcp-01'), ('access', 'chaos-k8s-01')],
                   profile=dict(role='DevOps engineer', department='Engineering', technical='technical', skills=['Kubernetes', 'Terraform', 'AWS CLI', 'SSH'],
                                tenure_days=900, status='active', privilege='high', device='LT-ENG-021', paw=None, access='standing', mfa='Authenticator push',
                                phish_rate=0.1, manager='cto')),
    'svc-deploy': dict(group='service', type='service', country='IE', ip='10.70.1.10', device=None,
                       acts=[('access', 'ci-runner-01'), ('access', 'beh-app-01')],
                       profile=dict(role='CI/CD deploy service account', department='DevOps', technical='automation', skills=['deploy'], tenure_days=1100,
                                    status='active', privilege='high', device=None, paw=None, access='standing (non-interactive)', mfa='n/a (workload identity)',
                                    phish_rate=0.0, manager='m.chen')),
    'svc-backup': dict(group='service', type='service', country='IE', ip='10.40.0.5', device=None,
                       acts=[('read', 'beh-db-01'), ('read', 'upg-sql-01')],
                       profile=dict(role='Backup service account', department='IT', technical='automation', skills=['backup'], tenure_days=1200,
                                    status='active', privilege='high', device=None, paw=None, access='standing (non-interactive)', mfa='n/a (workload identity)',
                                    phish_rate=0.0, manager='k.osei')),
    'a.rao': dict(group='finance', country='IN', ip='10.20.1.11', device='LT-FIN-011',
                  acts=[('login', 'vpn-gw-01'), ('access', 'office-ws-01'), ('access', 'erp-app'), ('read', 'finance-share')],
                  profile=dict(role='Finance manager', department='Finance', technical='non-technical', skills=['Excel', 'ERP', 'Power BI'], tenure_days=3100,
                               status='active', privilege='standard', device='LT-FIN-011', paw=None, access='standard', mfa='Authenticator push', phish_rate=0.0, manager='cfo')),
    's.patel': dict(group='finance', country='IN', ip='10.20.1.12', device='LT-FIN-012',
                    acts=[('login', 'vpn-gw-01'), ('access', 'office-ws-02'), ('access', 'erp-app'), ('read', 'finance-share')],
                    profile=dict(role='Accounts payable clerk', department='Finance', technical='non-technical', skills=['Excel', 'ERP'], tenure_days=95,
                                 status='notice-period', privilege='standard', device='LT-FIN-012', paw=None, access='standard', mfa='SMS', phish_rate=0.2, manager='a.rao')),
    'j.ortiz': dict(group='finance', country='IN', ip='10.20.1.13', device='LT-FIN-013',
                    acts=[('login', 'vpn-gw-01'), ('access', 'office-ws-03'), ('access', 'erp-app'), ('read', 'finance-share')],
                    profile=dict(role='Financial analyst', department='Finance', technical='non-technical', skills=['Excel', 'ERP', 'SQL reports'], tenure_days=2100,
                                 status='active', privilege='standard', device='LT-FIN-013', paw=None, access='standard', mfa='Authenticator push', phish_rate=0.4, manager='a.rao')),
}

# ---------------------------------------------------------------- normal network traffic: (src, dst, port, MB low, MB high, external)
FLOWS = [
    ('10.30.0.22', 'vpn-gw-01', 443, 1, 20, False), ('10.30.0.25', 'vpn-gw-01', 443, 1, 20, False), ('10.30.0.21', 'vpn-gw-01', 443, 1, 20, False),
    ('10.20.1.11', 'vpn-gw-01', 443, 1, 10, False), ('10.20.1.12', 'vpn-gw-01', 443, 1, 10, False), ('10.20.1.13', 'vpn-gw-01', 443, 1, 10, False),
    ('vpn-gw-01', 'office-ws-01', 3389, 1, 30, False), ('vpn-gw-01', 'erp-app', 443, 1, 15, False), ('office-ws-02', 'finance-share', 445, 2, 40, False),
    ('office-ws-01', 'ad-dc-01', 389, 0.1, 1, False), ('office-ws-03', 'finance-share', 445, 2, 40, False),
    ('www-public', 'beh-web-01', 8080, 5, 60, False), ('beh-web-01', 'beh-app-01', 8080, 5, 60, False), ('beh-app-01', 'beh-db-01', 5432, 10, 80, False),
    ('payments-api', 'beh-db-01', 5432, 2, 20, False), ('ci-runner-01', 'beh-app-01', 22, 1, 30, False), ('devops-mcp-01', 'ci-runner-01', 8080, 1, 10, False),
    ('upg-vm-01', 'upg-sql-01', 1433, 5, 50, False), ('upg-vm-01', 'upg-keyvault', 443, 0.1, 1, False), ('chaos-k8s-01', 'upg-vm-01', 443, 1, 10, False),
    ('beh-app-01', 'ext:payments-gateway.example', 443, 1, 8, True), ('ci-runner-01', 'ext:registry.example', 443, 20, 200, True),
]
