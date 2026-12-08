"""Python and Node packages installed for the whole Mac, checked against OSV.

Advisories for PyPI and npm packages are filed per package ecosystem (GitHub
advisories, PyPA, OSV), mostly without the NVD CPE names the CVE matcher
uses, so these packages are looked up on osv.dev instead. Only on request
(--packages): the lookup sends each package's name and version to osv.dev.

Read: site-packages of python.org Python, Homebrew Python and the user's own
(pip install --user), and the global node_modules of Homebrew and npm. Project
folders and virtual environments are not read; they belong to their projects.
"""
import glob
import json
import os
import re

from . import netutil
from .versioncmp import compare_versions

OSV_BATCH = 'https://api.osv.dev/v1/querybatch'
OSV_VULN = 'https://api.osv.dev/v1/vulns/'
OSV_PAGE = 'https://osv.dev/vulnerability/'
# osv.dev takes up to 1000 queries in one batch; each record is one more request.
_BATCH = 500
MAX_DETAILS = 300

_HOME = os.path.expanduser('~')
PYTHON_DIRS = ('/Library/Frameworks/Python.framework/Versions/*/lib/python*/site-packages',
               '/opt/homebrew/lib/python3*/site-packages',
               '/usr/local/lib/python3*/site-packages',
               _HOME + '/Library/Python/*/lib/python/site-packages')
NODE_DIRS = ('/opt/homebrew/lib/node_modules', '/usr/local/lib/node_modules',
             _HOME + '/.npm-global/lib/node_modules')

_DIST_INFO = re.compile(r'^(?P<name>.+?)-(?P<version>[^-]+)\.(dist-info|egg-info)$')
_GHSA_SEVERITY = {'CRITICAL': 'Critical', 'HIGH': 'High', 'MODERATE': 'Medium', 'MEDIUM': 'Medium',
                  'LOW': 'Low'}


def pypi_name(name):
    """PEP 503 form, the one OSV files PyPI packages under."""
    return re.sub(r'[-_.]+', '-', name).lower()


def python_packages(patterns=PYTHON_DIRS):
    out = []
    for folder in sorted({f for p in patterns for f in glob.glob(p)}):
        try:
            names = os.listdir(folder)
        except OSError:
            continue
        for entry in names:
            m = _DIST_INFO.match(entry)
            if m:
                out.append({'ecosystem': 'PyPI', 'name': pypi_name(m.group('name')),
                            'version': m.group('version'), 'location': folder})
    return _dedupe(out)


def node_packages(folders=NODE_DIRS):
    out = []
    for folder in folders:
        try:
            entries = sorted(os.listdir(folder))
        except OSError:
            continue
        for entry in entries:
            # Scoped packages (@scope/name) sit one folder deeper.
            subs = [os.path.join(entry, s) for s in _listdir(os.path.join(folder, entry))] \
                if entry.startswith('@') else [entry]
            for sub in subs:
                info = _read_json(os.path.join(folder, sub, 'package.json'))
                if isinstance(info.get('name'), str) and isinstance(info.get('version'), str):
                    out.append({'ecosystem': 'npm', 'name': info['name'], 'version': info['version'],
                                'location': folder})
    return _dedupe(out)


def _listdir(path):
    try:
        return sorted(os.listdir(path))
    except OSError:
        return []


def _read_json(path):
    try:
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _dedupe(packages):
    seen, out = set(), []
    for p in packages:
        key = (p['ecosystem'], p['name'], p['version'])
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def _post(url, body):
    return netutil.http_post_json(url, body, timeout=60)


def _get(url):
    return netutil.http_get_json(url, timeout=60)


def query(packages, post=_post):
    """{index into packages: [OSV ids]} for the packages with known vulnerabilities."""
    hits = {}
    for start in range(0, len(packages), _BATCH):
        chunk = packages[start:start + _BATCH]
        answer = post(OSV_BATCH, {'queries': [
            {'package': {'name': p['name'], 'ecosystem': p['ecosystem']}, 'version': p['version']}
            for p in chunk]})
        for i, result in enumerate((answer or {}).get('results') or []):
            ids = [v.get('id') for v in (result or {}).get('vulns') or [] if v.get('id')]
            if ids and i < len(chunk):
                hits[start + i] = ids
    return hits


def severity(record):
    """GitHub's rating when the record carries one; OSV's own CVSS vectors need a
    calculator this tool does not have, so other records are Unknown."""
    rating = str((record.get('database_specific') or {}).get('severity') or '').upper()
    return _GHSA_SEVERITY.get(rating, 'Unknown')


def fixed_version(record, package):
    """The lowest fixed version above the installed one for this package in an OSV
    record, or ''. A record can list one fix per release line."""
    fixes = []
    for affected in record.get('affected') or []:
        pkg = affected.get('package') or {}
        if pkg.get('ecosystem') != package['ecosystem']:
            continue
        name = pkg.get('name') or ''
        if (pypi_name(name) if package['ecosystem'] == 'PyPI' else name) != package['name']:
            continue
        for r in affected.get('ranges') or []:
            fixes += [e['fixed'] for e in r.get('events') or [] if e.get('fixed')]
    later = [f for f in fixes if compare_versions(f, package['version']) > 0]
    if not later:
        return ''
    best = later[0]
    for f in later[1:]:
        if compare_versions(f, best) < 0:
            best = f
    return best


def finding(package, record):
    cves = sorted(a for a in record.get('aliases') or [] if a.startswith('CVE-'))
    fix = fixed_version(record, package)
    return {'ecosystem': package['ecosystem'], 'package': package['name'], 'version': package['version'],
            'location': package['location'], 'id': record.get('id') or '', 'cves': cves,
            'summary': (record.get('summary') or record.get('details') or '').strip().split('\n')[0][:240],
            'severity': severity(record), 'fixed_in': fix,
            'action': ('Update %s to %s or later.' % (package['name'], fix)) if fix
            else 'No fixed version on record: read the advisory.',
            'url': OSV_PAGE + (record.get('id') or '')}


def check(packages, post=_post, get=_get):
    """Look the packages up on osv.dev. Returns {'checked', 'findings', 'notes'}."""
    notes = []
    hits = query(packages, post)
    ids = sorted({i for found in hits.values() for i in found})
    records = {}
    for vid in ids[:MAX_DETAILS]:
        try:
            records[vid] = get(OSV_VULN + vid)
        except (OSError, ValueError) as e:
            notes.append('Could not read %s from osv.dev (%s).' % (vid, e))
    if len(ids) > MAX_DETAILS:
        notes.append('%d advisories were found; the first %d were read.' % (len(ids), MAX_DETAILS))
    findings = []
    for index, found in sorted(hits.items()):
        # PyPA and GitHub often both file the same CVE; one finding per CVE per package,
        # keeping the record that carries a severity.
        kept = {}
        for vid in found:
            f = finding(packages[index], records.get(vid) or {'id': vid})
            key = f['cves'][0] if f['cves'] else f['id']
            if key not in kept or (kept[key]['severity'] == 'Unknown' and f['severity'] != 'Unknown'):
                kept[key] = f
        findings += kept.values()
    order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Unknown': 4}
    findings.sort(key=lambda f: (order.get(f['severity'], 9), f['package'], f['id']))
    return {'checked': len(packages), 'findings': findings, 'notes': notes}


def by_package(findings):
    """One summary per package: advisories, worst severity and the version that
    clears every advisory with a known fix ('' when none has one)."""
    order = ['Critical', 'High', 'Medium', 'Low', 'Unknown']
    groups = {}
    for f in findings:
        g = groups.setdefault((f['ecosystem'], f['package'], f['version']),
                              {'ecosystem': f['ecosystem'], 'package': f['package'], 'version': f['version'],
                               'advisories': 0, 'worst': 'Unknown', 'update_to': ''})
        g['advisories'] += 1
        if order.index(f['severity']) < order.index(g['worst']):
            g['worst'] = f['severity']
        if f['fixed_in'] and (not g['update_to'] or compare_versions(f['fixed_in'], g['update_to']) > 0):
            g['update_to'] = f['fixed_in']
    return sorted(groups.values(), key=lambda g: (order.index(g['worst']), g['package']))


def collect():
    return python_packages() + node_packages()
