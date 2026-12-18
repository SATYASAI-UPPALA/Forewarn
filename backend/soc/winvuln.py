"""Real vulnerability scanning for Windows machines, with no agent on them.

Each machine's exact Windows build (Azure VM instance view, else its image version; this host from the registry)
is compared with the fixed builds Microsoft publishes for every CVE in its security updates (the public MSRC
CVRF API). A CVE is open when the machine's build is older than every build that fixes it.
"""
import json
import re
import sys
import time
import urllib.request

MSRC = 'https://api.msrc.microsoft.com/cvrf/v3.0'
ARG = 'https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01'
ARM = 'https://management.azure.com'
ARM_SCOPE = 'https://management.azure.com/.default'

# Windows build number -> the product name MSRC uses (client, server)
BRANCHES = {
    26200: ('Windows 11 Version 25H2', None),
    26100: ('Windows 11 Version 24H2', 'Windows Server 2025'),
    22631: ('Windows 11 Version 23H2', None),
    22621: ('Windows 11 Version 22H2', None),
    20348: (None, 'Windows Server 2022'),
    19045: ('Windows 10 Version 22H2', None),
    17763: ('Windows 10 Version 1809', 'Windows Server 2019'),
    14393: ('Windows 10 Version 1607', 'Windows Server 2016'),
}


def parse_build(text):
    """'10.0.26200.9725', '26200.9725.261024' or (26200, 9725) -> (26200, 9725), else None."""
    if isinstance(text, (tuple, list)):
        return tuple(int(x) for x in text[:2])
    nums = [int(x) for x in re.findall(r'\d+', str(text or ''))]
    for i, n in enumerate(nums):
        if n in BRANCHES and i + 1 < len(nums):
            return n, nums[i + 1]
    return None


def product_names(build, server):
    client, srv = BRANCHES.get(build[0], (None, None))
    if server and srv:
        return [srv, srv + ' (Server Core installation)']
    if client:
        return [client + ' for x64-based Systems', client + ' for ARM64-based Systems']
    return []


def _get(url, timeout=120):
    with urllib.request.urlopen(urllib.request.Request(url, headers={'Accept': 'application/json'}), timeout=timeout) as r:
        return json.load(r)


def msrc_catalogue(products, months=3, log=None):
    """{cve: dict(title, severity, cvss, exploited, kb, fixed={product: [builds]})} for the given MSRC product names,
    from the latest `months` monthly security updates."""
    ups = _get(f'{MSRC}/updates', 30)['value']
    ups = sorted(ups, key=lambda u: u.get('InitialReleaseDate') or '')[-months:]
    want = set(products)
    out = {}
    for u in ups:
        t = time.time()
        doc = _get(f"{MSRC}/cvrf/{u['ID']}", 180)
        ids = {p['ProductID']: p['Value'] for p in doc.get('ProductTree', {}).get('FullProductName', []) if p.get('Value') in want}
        n = 0
        for v in doc.get('Vulnerability', []):
            hits = []
            for r in v.get('Remediations', []):
                if r.get('Type') == 2 and r.get('FixedBuild'):
                    for pid in r.get('ProductID', []):
                        if pid in ids:
                            hits.append((ids[pid], r['FixedBuild'], (r.get('Description') or {}).get('Value')))
            if not hits:
                continue
            cve = v.get('CVE')
            rec = out.setdefault(cve, dict(cve=cve, title=(v.get('Title') or {}).get('Value') or cve, severity=None, cvss=None, exploited=False, kb=None, fixed={},
                                           released=u.get('InitialReleaseDate')))
            for prod, fb, kb in hits:
                b = parse_build(fb)
                if b:
                    rec['fixed'].setdefault(prod, []).append(list(b))
                if kb and str(kb).isdigit():
                    rec['kb'] = 'KB' + str(kb)
            for th in v.get('Threats', []):
                desc = (th.get('Description') or {}).get('Value') or ''
                if th.get('Type') == 3 and desc:
                    rec['severity'] = desc
                if th.get('Type') == 1 and 'Exploited:Yes' in desc:
                    rec['exploited'] = True
            for s in v.get('CVSSScoreSets', []):
                if s.get('BaseScore') is not None and set(s.get('ProductID', [])) & set(ids):
                    rec['cvss'] = max(rec['cvss'] or 0, float(s['BaseScore']))
            n += 1
        if log:
            log(f"{u['ID']}: {n} CVEs for {', '.join(sorted(set(ids.values()))) or 'none of the products'} ({round(time.time() - t)} s)")
    return out


def open_cves(build, products, catalogue):
    """CVEs whose every fixed build for this machine's products is newer than its build."""
    res = []
    for rec in catalogue.values():
        fixes = [tuple(b) for p in products for b in rec['fixed'].get(p, []) if b[0] == build[0]]
        if fixes and build < min(fixes):
            res.append(dict(rec, fixed_build=f'{build[0]}.{min(fixes)[1]}'))
    return res


def azure_machines(az):
    """Windows VMs of the subscription with their exact build: instance view (running OS) when the VM agent reports it, else the image version."""
    st, r = az._call(ARG, ARM_SCOPE, dict(subscriptions=[az.sub], query=(
        "resources | where type =~ 'microsoft.compute/virtualmachines' | project id, name, location, "
        "osType=tostring(properties.storageProfile.osDisk.osType), image=properties.storageProfile.imageReference, "
        "power=tostring(properties.extended.instanceView.powerState.code)")), timeout=60)
    if st != 200:
        raise RuntimeError(f'Resource Graph HTTP {st}')
    out = []
    for vm in r.get('data') or []:
        if (vm.get('osType') or '').lower() != 'windows':
            continue
        img = vm.get('image') or {}
        build, how = None, None
        try:
            s2, iv = az._call(f"{ARM}{vm['id']}/instanceView?api-version=2024-07-01", ARM_SCOPE, timeout=30)
            if s2 == 200:
                build, how = parse_build(iv.get('osVersion')), 'running OS (VM agent)'
        except Exception:
            pass
        if not build:
            build, how = parse_build(img.get('exactVersion')), f"image {img.get('offer', '')} {img.get('exactVersion', '')}".strip()
        if build:
            out.append(dict(name=vm['name'], id=vm['id'], build=build, how=how, power=vm.get('power'),
                            server='server' in (img.get('offer', '') + img.get('sku', '')).lower()))
    return out


def this_host():
    """This machine's Windows build from the registry (build and update revision), or None off Windows."""
    if sys.platform != 'win32':
        return None
    import socket
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Microsoft\Windows NT\CurrentVersion') as k:
        build = int(winreg.QueryValueEx(k, 'CurrentBuildNumber')[0])
        ubr = int(winreg.QueryValueEx(k, 'UBR')[0])
        name = winreg.QueryValueEx(k, 'ProductName')[0]
        try:
            itype = winreg.QueryValueEx(k, 'InstallationType')[0]
        except OSError:
            itype = ''
    return dict(name=socket.gethostname(), build=(build, ubr), how=f'registry ({name})', server='server' in (itype + name).lower())
