"""Report writers: one self-contained HTML page, plus JSON and CSV."""
import csv
import glob
import json
import os
import re
import stat
from html import escape as e

from . import fix_matrix, hardening, macutil, malware_scan, plural, virus_scan

SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Unknown')

_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1c2330;--dim:#5d6878;--line:#dfe3ea;--accent:#1f5fbf;
--crit:#a8071a;--high:#c2410c;--med:#a16207;--low:#3f6212;--info:#475569;--ok:#166534;--code:#eef1f5}
@media(prefers-color-scheme:dark){:root{--bg:#12161c;--card:#1a2029;--ink:#e4e8ee;--dim:#98a3b3;
--line:#2c3542;--accent:#7fb0ff;--crit:#ff7b84;--high:#ff9a5c;--med:#e9c15b;--low:#a3d977;
--info:#a8b3c4;--ok:#7fd69b;--code:#232b36}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Helvetica Neue",sans-serif}
main{max-width:1180px;margin:0 auto;padding:24px 20px 60px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:34px 0 10px;padding-top:6px;scroll-margin-top:44px}
h3{font-size:14px;margin:18px 0 6px}
p{margin:6px 0}a{color:var(--accent)}.dim{color:var(--dim)}
nav{position:sticky;top:0;background:var(--bg);border-bottom:1px solid var(--line);padding:8px 20px;
display:flex;gap:16px;flex-wrap:wrap;font-size:13px;z-index:2}
nav a{text-decoration:none}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:12px;margin:16px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 16px}
.card b.big{font-size:26px;display:block;line-height:1.2}
.box{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:6px 16px 12px;margin:10px 0}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--dim);font-weight:600;white-space:nowrap}
tr:last-child td{border-bottom:0}
td.n{white-space:nowrap}
table:not(.cmds) td:last-child:not(.n){min-width:18em}
.wrap{overflow-x:auto}
code,pre{font:12.5px ui-monospace,Menlo,monospace;background:var(--code);border-radius:4px}
code{padding:1px 5px;word-break:break-word}pre{padding:8px 10px;white-space:pre-wrap;word-break:break-word;margin:6px 0}
.tag{display:inline-block;padding:0 8px;border-radius:10px;font-size:12px;font-weight:600;border:1px solid currentColor;white-space:nowrap}
.Critical,.fail{color:var(--crit)}.High{color:var(--high)}.Medium,.warn{color:var(--med)}
.Low{color:var(--low)}.Info,.Unknown,.unknown{color:var(--info)}.pass{color:var(--ok)}
.kev{color:var(--crit);font-weight:700}
ol.todo{margin:8px 0;padding-left:22px}ol.todo li{margin:6px 0}
details{margin:6px 0}summary{cursor:pointer;color:var(--accent)}
.tools{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:8px 0}.tools input{min-width:280px}
input,select{font:inherit;padding:5px 8px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--ink)}
ul{margin:6px 0;padding-left:20px}
.cmd{display:flex;gap:8px;align-items:flex-start;margin:6px 0}.cmd pre{flex:1;margin:0}
.cmds td{vertical-align:middle}.cmds td:first-child{width:24%}
button.copy{font:inherit;font-size:13px;padding:5px 12px;border:1px solid var(--line);border-radius:6px;
background:var(--card);color:var(--ink);cursor:pointer;white-space:nowrap}button.copy:hover{border-color:var(--accent)}
.all pre{max-height:9em;overflow:auto}
@media print{nav,.tools,button.copy{display:none}body{background:#fff;color:#000}main{max-width:none;padding:0}
.card,.box,table{border-color:#bbb}tr{break-inside:avoid}a{color:inherit}}
"""

_JS = """
function mvsFilter(){var q=document.getElementById('q').value.toLowerCase(),
s=document.getElementById('sev').value,rows=document.querySelectorAll('#matrix tbody tr'),n=0;
rows.forEach(function(r){var ok=(!s||r.dataset.sev===s)&&(!q||r.textContent.toLowerCase().indexOf(q)>=0);
r.style.display=ok?'':'none';if(ok)n++;});document.getElementById('shown').textContent=n+' shown';}
function mvsCopy(b){var t=b.parentNode.querySelector('pre').textContent;
function done(){b.textContent='Copied';setTimeout(function(){b.textContent='Copy';},1500);}
function old(){var a=document.createElement('textarea');a.value=t;document.body.appendChild(a);a.select();
try{document.execCommand('copy');done();}catch(x){}document.body.removeChild(a);}
if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(t).then(done,old);}else{old();}}
window.addEventListener('beforeprint',function(){document.querySelectorAll('details').forEach(function(d){d.open=true;});});
"""


def _cmd(text):
    return ('<div class="cmd"><pre>%s</pre><button type="button" class="copy" onclick="mvsCopy(this)">'
            'Copy</button></div>' % e(text))


def _tag(text, cls=None):
    return '<span class="tag %s">%s</span>' % (e(cls or text), e(text))


def _link(url, text):
    if not str(url).lower().startswith(('https://', 'http://')):
        return e(text)
    return '<a href="%s" target="_blank" rel="noopener noreferrer">%s</a>' % (e(url, True), e(text))


def _table(headers, rows, table_id=''):
    head = ''.join('<th>%s</th>' % e(h) for h in headers)
    return ('<div class="wrap"><table%s><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>'
            % (' id="%s"' % table_id if table_id else '', head, ''.join(rows)))


def count_by_severity(findings):
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f.get('severity') if f.get('severity') in counts else 'Unknown'] += 1
    return counts


# Virus detections and serious malware leads come first, then updates; the
# last _SETTING_STEPS_RESERVED slots are held for settings.
_VIRUS_STEPS = 2
_STEPS_THROUGH_MALWARE = 4
_SETTING_STEPS_RESERVED = 2


def first_steps(result, limit=8):
    """The few actions that remove the most risk, in order."""
    steps = []
    virus = result.get('virus') or {}
    for f in (virus.get('findings') or [])[:_VIRUS_STEPS]:
        steps.append((f.get('severity') or 'High', f['title'], f['fix']))
    for f in ((result.get('malware') or {}).get('findings') or []):
        if f['severity'] in ('Critical', 'High') and len(steps) < _STEPS_THROUGH_MALWARE:
            steps.append((f['severity'], f['title'], f.get('fix') or ''))
    vuln = result.get('vulnerabilities') or {}
    for p in vuln.get('plan') or []:
        if p['confidence'] == 'name' or len(steps) >= limit - _SETTING_STEPS_RESERVED:
            continue
        if p['kev_count'] or p['worst_severity'] in ('Critical', 'High'):
            what = 'Update %s%s: closes %s%s' % (
                p['product'], ' to ' + p['target_version'] if p['target_version'] else '',
                plural(p['cve_count'], 'CVE'), ', %d exploited in real attacks' % p['kev_count'] if p['kev_count'] else '')
            # A brew command can be pasted; the others only open an updater, so say it in words.
            how = p['command'] if p.get('method') == 'brew' else (p['steps'] or [p['command']])[0]
            steps.append((p['worst_severity'], what, how))
    for h in result.get('hardening') or []:
        if h['status'] == 'fail' and h['severity'] in ('Critical', 'High') and len(steps) < limit:
            steps.append((h['severity'], '%s (now: %s)' % (h['title'], h['current']),
                          (h['steps'] or h['commands'] or [''])[0]))
    return steps[:limit]


# ------------------------------------------------------------------- HTML ----
_MATRIX_HEADERS = ['CVE', 'Severity', 'Product', 'Vulnerable', 'Fixed in', 'Action']


def _severity_line(counts):
    return ', '.join('<span class="%s">%d %s</span>' % (s, counts[s], s.lower())
                     for s in ('Critical', 'High', 'Medium', 'Low'))


def _summary(result):
    vuln = result.get('vulnerabilities')
    out = ['<div class="cards">']
    if vuln is not None:
        c = count_by_severity(vuln['findings'])
        kev = sum(1 for f in vuln['findings'] if f.get('kev'))
        out.append('<div class="card"><b class="big">%d</b>open CVEs in %s<br>%s%s</div>'
                   % (len(vuln['findings']), plural(len([p for p in vuln['plan'] if p['confidence'] != 'name']), 'product'),
                      _severity_line(c),
                      '<br><span class="kev">%d exploited in real attacks</span>' % kev if kev else ''))
    virus = result.get('virus')
    if virus is not None:
        xp = virus.get('xprotect') or {}
        active = virus_scan.protection_on(virus)
        out.append('<div class="card"><b class="big %s">%s</b>XProtect%s<br>%s on record, '
                   '%d unresolved</div>' % ('pass' if active else 'fail', 'On' if active else 'Check',
                                            ', definitions %s' % e(xp['version']) if xp.get('version') else '',
                                            plural(len(virus.get('detections') or []), 'detection'),
                                            len(virus.get('findings') or [])))
    malware = result.get('malware')
    if malware is not None:
        real = [f for f in malware['findings'] if f['severity'] != 'Info']
        c = count_by_severity(real)
        out.append('<div class="card"><b class="big">%d</b>malware %s to review<br>%s</div>'
                   % (len(real), 'lead' if len(real) == 1 else 'leads', _severity_line(c)))
    hard = result.get('hardening')
    if hard is not None:
        counts = hardening.summarize(hard)
        fail, warn = counts['fail'], counts['warn']
        out.append('<div class="card"><b class="big">%d</b>%s to fix<br>%d more suggested, '
                   '%d already fine</div>' % (fail, 'setting' if fail == 1 else 'settings', warn, counts['pass']))
    out.append('</div>')
    steps = first_steps(result)
    if steps:
        out.append('<div class="box"><h3>Do these first</h3><ol class="todo">')
        for sev, what, how in steps:
            out.append('<li>%s %s%s</li>' % (_tag(sev), e(what),
                                            '<br><span class="dim">%s</span>' % e(how) if how else ''))
        out.append('</ol></div>')
    else:
        out.append('<div class="box"><p>Nothing urgent was found.</p></div>')
    return ''.join(out)


def _plan_rows(plan):
    rows = []
    for p in plan:
        how = ''.join('<li>%s</li>' % e(s) for s in p['steps'])
        rows.append('<tr><td><b>%s</b><br><span class="dim">installed: %s</span></td><td class="n">%s</td>'
                    '<td class="n">%d%s</td><td class="n">%s</td><td><ul>%s</ul></td></tr>' % (
                        e(p['product']), e(p['installed_version']), e(p['target_version'] or 'current release'),
                        p['cve_count'], ' <span class="kev">(%d exploited)</span>' % p['kev_count']
                        if p['kev_count'] else '', _tag(p['worst_severity']), how))
    return rows


def _commands(plan):
    rows = []
    for _title, entries in fix_matrix.plan_groups(plan):
        for p in entries:
            if p['command']:
                rows.append('<tr><td>%s</td><td>%s</td></tr>' % (e(p['product']), _cmd(p['command'])))
    if not rows:
        return ''
    out = ['<h3 id="commands">Commands</h3>',
           '<div class="wrap"><table class="cmds"><tbody>%s</tbody></table></div>' % ''.join(rows)]
    combined = fix_matrix.combined_command(plan)
    if combined:
        count = len(fix_matrix.brew_steps(plan))
        rest = [p['product'] for p in plan if p.get('method') != 'brew']
        out.append('<h3>Update everything Homebrew can, in one command</h3><div class="box all">%s'
                   '<p class="dim">Updates %s. Paste it into Terminal. Casks of apps that are '
                   'open may ask you to quit them first.%s</p></div>' % (
                       _cmd(combined), plural(count, 'program'),
                       ' Not covered, update another way: %s.' % e(', '.join(rest)) if rest else ''))
    return ''.join(out)


def _matrix_rows(rows):
    out = []
    for f in rows:
        score = '' if f.get('cvss_score') is None else '%.1f' % f['cvss_score']
        notes = []
        if f.get('kev'):
            notes.append('<span class="kev">exploited</span>')
        if f.get('confidence') == 'likely':
            notes.append('<span class="dim" title="The vendor record had to be interpreted">likely</span>')
        out.append('<tr data-sev="%s"><td class="n">%s<br><span class="dim">%s</span></td><td class="n">%s %s</td>'
                   '<td>%s<br><span class="dim">%s</span></td><td>%s</td><td class="n">%s</td>'
                   '<td>%s %s<details><summary>details</summary>%s %s</details></td></tr>' % (
                       e(f.get('severity') or 'Unknown'), _link(f.get('nvd_url') or '', f['cve_id']),
                       e(f.get('published') or ''), _tag(f.get('severity') or 'Unknown'), score,
                       e(f.get('product') or ''), e(f.get('installed_version') or ''),
                       e(f.get('vulnerable_range') or ''), e(f.get('fixed_in') or 'not on record'),
                       e(f.get('action') or ''), ' '.join(notes), e(f.get('description') or ''),
                       _link(f.get('advisory') or '', 'advisory') if f.get('advisory') else ''))
    return out


def _vulnerabilities(vuln, meta):
    out = ['<h2 id="plan">Fix plan</h2>']
    db = meta.get('database') or {}
    out.append('<p class="dim">Compared against %s CVE records from the NVD%s. One update usually '
               'closes many CVEs, so start here; the matrix below lists every CVE.</p>'
               % ('{:,}'.format(db.get('records') or 0),
                  ', last synchronised ' + e(str(db['last_sync'])) if db.get('last_sync') else ''))
    plan = [p for p in vuln['plan'] if p['confidence'] != 'name']
    if plan:
        for title, entries in fix_matrix.plan_groups(plan):
            out.append('<h3>%s (%d)</h3>' % (e(title), len(entries)))
            out.append(_table(['Product', 'Update to', 'CVEs', 'Worst', 'How'], _plan_rows(entries)))
        out.append(_commands(plan))
    else:
        out.append('<div class="box"><p>No known vulnerabilities match the installed versions.</p></div>')
    out.append('<h2 id="matrix-h">Fix matrix</h2>')
    if vuln['findings']:
        out.append('<div class="tools"><input id="q" placeholder="Filter: CVE, product, text" '
                   'aria-label="Filter the fix matrix" oninput="mvsFilter()"><select id="sev" '
                   'aria-label="Severity" onchange="mvsFilter()"><option value="">'
                   'All severities</option>%s</select><span id="shown" class="dim">%d shown</span></div>'
                   % (''.join('<option>%s</option>' % s for s in SEVERITIES), len(vuln['findings'])))
        out.append(_table(_MATRIX_HEADERS,
                          _matrix_rows(vuln['findings']), 'matrix'))
    else:
        out.append('<div class="box"><p>Empty: nothing to fix.</p></div>')
    if vuln.get('name_matches'):
        out.append('<h3>Possible matches, by name only</h3><p class="dim">These programs are not in '
                   'the product map. They were matched to CVE records by name and publisher, which '
                   'can hit an unrelated product of the same name. Read the CVE before acting. '
                   'They are not counted above.</p>')
        out.append(_table(_MATRIX_HEADERS,
                          _matrix_rows(vuln['name_matches'])))
    return ''.join(out)


def _virus(virus):
    xp = virus.get('xprotect') or {}
    out = ['<h2 id="virus">Virus scan</h2>']

    def yn(v):
        if v is None:
            return '<span class="unknown">unknown</span>'
        return '<span class="%s">%s</span>' % ('pass' if v else 'fail', 'on' if v else 'off')
    if xp.get('available'):
        out.append('<div class="box"><p><b>XProtect</b>: definitions %s, updated %s%s. Launch scans %s, '
                   'background scans %s. Gatekeeper %s.</p><p class="dim">XProtect checks apps and files '
                   'when they open; XProtect Remediator%s scans the disk in the background and removes '
                   'what it knows.</p></div>' % (
                       e(xp['version']), e(xp.get('updated') or 'unknown'),
                       ' (%d days ago)' % xp['age_days'] if xp.get('age_days') is not None else '',
                       yn(xp.get('launch_scans')), yn(xp.get('background_scans')), yn(virus.get('gatekeeper')),
                       ' ' + e(xp['remediator_version']) if xp.get('remediator_version') else ''))
    else:
        out.append('<div class="box"><p>XProtect status could not be read.</p></div>')
    h = virus.get('history') or {}
    if h.get('available'):
        out.append('<p>XProtect Remediator: %s from %s in the last %d days, '
                   'last at %s.</p>' % (plural(h.get('scans', 0), 'scan result'), plural(h.get('plugins', 0), 'plug-in'),
                                        virus_scan.HISTORY_DAYS, e(h.get('last_scan') or 'unknown')))
    else:
        out.append('<p class="dim">XProtect Remediator history could not be read from the unified log%s.</p>'
                   % (': ' + e(h['error']) if h.get('error') else ''))
    d = virus.get('defender')
    if d:
        out.append('<p><b>Microsoft Defender</b>: health %s, real-time protection %s, definitions %s.</p>'
                   % (yn(d.get('healthy')), yn(d.get('realtime')), e(d.get('definitions') or '?')))
    others = [p for p in virus.get('products') or [] if p['name'] != 'Microsoft Defender' or not d]
    if others:
        out.append('<p>Other security products installed: %s</p>' % e(', '.join(p['name'] for p in others)))
    for scan in virus.get('scans') or []:
        out.append('<div class="box"><p><b>%s %s scan</b>%s: %s (%d s)</p></div>' % (
            e(scan['engine']), e(scan['type']), ' of <code>%s</code>' % e(scan['path']) if scan.get('path') else '',
            e(scan['message']), scan.get('seconds') or 0))
    if not virus.get('scans'):
        out.append('<p class="dim">No ClamAV scan was run. With ClamAV installed (<code>brew install clamav</code>), '
                   'pick one under "ClamAV scan" in the window, or pass <code>--scan quick</code>, '
                   '<code>--scan full</code> or <code>--scan-path FOLDER</code> on the command line.</p>')
    for f in virus.get('findings') or []:
        out.append('<div class="box"><p>%s <b>%s</b></p><p>%s</p><p class="dim">%s</p></div>'
                   % (_tag(f['severity']), e(f['title']), e(f['detail']), e(f['fix'])))
    det = virus.get('detections') or []
    if det:
        rows = ['<tr><td class="n">%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            e(x['detected']), e(x['engine']), e(x['threat']), '<span class="%s">%s</span>' % (
                'pass' if x['handled'] else 'fail', e(x['status'])),
            '<br>'.join('<code>%s</code>' % e(r) for r in x['resources'][:3])) for x in det[:50]]
        out.append('<h3>Detection history</h3>' + _table(['Detected', 'Engine', 'Threat', 'Outcome', 'Where'], rows))
    else:
        out.append('<p>No detections on record.</p>')
    return ''.join(out)


def _malware(malware):
    out = ['<h2 id="malware">Malware scan</h2>']
    s = malware['stats']
    out.append('<p class="dim">Checked %d processes, %s, %d files and %d signatures. A finding is a lead '
               'to check, not a verdict.</p>'
               % (s.get('processes', 0), malware_scan.autostart_text(s),
                  s.get('files', 0), s.get('signatures_checked', 0)))
    if not [f for f in malware['findings'] if f['severity'] != 'Info']:
        out.append('<div class="box"><p>No signs of malware in the places checked.</p></div>')
    if malware['findings']:
        rows = ['<tr><td class="n">%s</td><td class="n">%s</td><td><b>%s</b>%s%s</td><td>%s</td></tr>' % (
            _tag(f['severity']), e(f['category']), e(f['title']), '<br>' + e(f['detail']) if f.get('detail') else '',
            '<br><code>%s</code>' % e(f['path']) if f.get('path') else '', e(f.get('fix') or ''))
            for f in malware['findings']]
        out.append(_table(['Severity', 'Area', 'Finding', 'What to do'], rows))
    if malware.get('notes'):
        out.append('<ul class="dim">%s</ul>' % ''.join('<li>%s</li>' % e(n) for n in malware['notes']))
    return ''.join(out)


def _packages(pk):
    out = ['<h2 id="packages">Python and Node packages</h2>',
           '<p class="dim">%s installed for the whole Mac, looked up on osv.dev. Project folders and '
           'virtual environments are not read.</p>' % plural(pk['checked'], 'package')]
    if not pk['findings']:
        out.append('<div class="box"><p>No advisories for these package versions.</p></div>')
    else:
        rows = ['<tr><td class="n">%s</td><td><b>%s %s</b> (%s)<br><span class="dim">%s</span></td>'
                '<td>%s<br>%s%s</td><td>%s</td></tr>' % (
                    _tag(f['severity']), e(f['package']), e(f['version']), e(f['ecosystem']),
                    e(f['location']), _link(f['url'], f['id']),
                    e(', '.join(f['cves'])) + '<br>' if f['cves'] else '', e(f['summary']), e(f['action']))
                for f in pk['findings']]
        out.append(_table(['Severity', 'Package', 'Advisory', 'What to do'], rows))
    if pk.get('notes'):
        out.append('<ul class="dim">%s</ul>' % ''.join('<li>%s</li>' % e(n) for n in pk['notes']))
    return ''.join(out)


def _hardening(items):
    out = ['<h2 id="hardening">Suggested system changes</h2>',
           '<p class="dim">Commands run in Terminal; most start with sudo and ask for your password. '
           'The fix plan script contains them commented out.</p>']
    labels = {'fail': 'fix', 'warn': 'suggested', 'pass': 'ok', 'unknown': 'unknown'}
    rows = []
    for h in items:
        how = ''
        if h['status'] != 'pass':
            how = ''.join('<li>%s</li>' % e(s) for s in h['steps'])
            how = '<ul>%s</ul>' % how if how else ''
            how += ''.join(_cmd(c) for c in h['commands'])
            if h.get('caution'):
                how += '<p class="warn">Caution: %s</p>' % e(h['caution'])
        rows.append('<tr><td class="n"><span class="tag %s">%s</span></td><td class="n">%s</td>'
                    '<td><b>%s</b><br><span class="dim">%s</span></td><td>%s</td><td>%s</td></tr>' % (
                        h['status'], labels[h['status']], _tag(h['severity']) if h['status'] != 'pass' else '',
                        e(h['title']), e(h['why']), e(h['current']), how))
    out.append(_table(['Status', 'Severity', 'Check', 'Now', 'How to change'], rows))
    return ''.join(out)


def _coverage(vuln, inventory):
    cov = vuln['coverage']
    checked = [c for c in cov if c['status'] == 'checked']
    other = [c for c in cov if c['status'] in ('not-comparable', 'no-version')]
    named = [c for c in cov if c['status'] == 'name-matched']
    nodata = [c for c in cov if c['status'] == 'no-data']
    parts = ['%s%s.' % (plural(len(inventory.get('software') or []), 'installed program'),
                        ' and macOS itself' if (inventory.get('os') or {}).get('version') else ''),
             '%d %s in the product map and compared version by version.' % (
                 len(checked), 'is' if len(checked) == 1 else 'are')]
    if named:
        parts.append('%d more %s matched by name.' % (len(named), 'was' if len(named) == 1 else 'were'))
    if nodata:
        parts.append('%d %s no CVE records under %s name.' % (
            len(nodata), 'has' if len(nodata) == 1 else 'have', 'its' if len(nodata) == 1 else 'their'))
    if other:
        parts.append('%d cannot be compared by version.' % len(other))
    if vuln.get('other_os'):
        parts.append('%s left out because %s only another operating system ("on Windows", '
                     '"on Android").' % (plural(vuln['other_os'], 'CVE record'),
                                         'it names' if vuln['other_os'] == 1 else 'they name'))
    out = ['<h2 id="coverage">Coverage</h2>', '<p>%s</p>' % ' '.join(parts)]
    rows = ['<tr><td>%s</td><td class="n">%s</td><td class="n">%d</td><td class="n">%s</td></tr>' % (
        e(c['name']), e(c['version']), c['records'],
        '<b class="High">%d</b>' % c['affected'] if c['affected'] else '0') for c in checked + named]
    out.append('<details><summary>Compared products (%d)</summary>%s</details>' % (
        len(rows), _table(['Product', 'Installed', 'CVE records read', 'Affecting this version'], rows)))
    if other:
        out.append('<details><summary>Not comparable (%d)</summary><ul>%s</ul></details>' % (
            len(other), ''.join('<li>%s: %s</li>' % (e(c['name']), e(c['note'])) for c in other)))
    if nodata:
        out.append('<details><summary>No CVE records found (%d)</summary><p class="dim">Either nothing '
                   'is known, or the vendor files its CVEs under another name.</p><p>%s</p></details>' % (
                       len(nodata), e(', '.join(c['name'] for c in nodata))))
    return ''.join(out)


_LIMITS = [
    'Version matching covers apps in /Applications and ~/Applications, Homebrew formulae and casks, '
    'and a few runtimes installed from .pkg files. Python and Node packages installed for the whole '
    'Mac are looked up on osv.dev only with --packages (or the window\'s "Python/Node packages" box); project '
    'folders and virtual environments are not read. Browser extensions, plug-ins, firmware and '
    'programs copied by hand elsewhere are not covered.',
    'macOS is matched by version. A CVE with no fixed version on record is treated as fixed when '
    'a macOS update was installed after the CVE was published, or when there is no update history '
    'to compare with.',
    'Some vendors (Microsoft 365, Steam) do not publish version ranges that can be compared; '
    'they are listed under "Not comparable".',
    'Records that say "all versions" with no fixed version and are older than a year are left '
    'out: they nearly always lack data instead of describing a flaw that is still open.',
    'The malware scan is heuristic. It can miss well-hidden malware and it can flag developer '
    'tools. It does not replace XProtect or another antivirus engine.',
    'Without Full Disk Access for the Terminal or app running the scan, some folders and logs '
    'cannot be read; those checks say so.',
]


def render_html(result):
    meta = result['meta']
    vuln = result.get('vulnerabilities')
    nav = [('#summary', 'Summary')]
    body = ['<h1>MacVulCheck report</h1>',
            '<p class="dim">%s, %s. Generated %s by MacVulCheck %s%s.%s</p>' % (
                e(meta.get('host') or ''), e(meta.get('os_label') or ''), e(meta.get('generated') or ''),
                e(meta.get('version') or ''),
                ' in %d s' % meta['elapsed'] if meta.get('elapsed') else '',
                ' <b>%s</b>' % e(meta['mode_note']) if meta.get('mode_note') else ''),
            '<div id="summary">%s</div>' % _summary(result)]
    if meta.get('since_last'):
        body.append('<p>%s</p>' % e(since_last_text(meta['since_last'])))
    if vuln is not None:
        nav += [('#plan', 'Fix plan'), ('#matrix-h', 'Fix matrix')]
        body.append(_vulnerabilities(vuln, meta))
    if result.get('virus') is not None:
        nav.append(('#virus', 'Virus scan'))
        body.append(_virus(result['virus']))
    if result.get('malware') is not None:
        nav.append(('#malware', 'Malware scan'))
        body.append(_malware(result['malware']))
    if result.get('packages') is not None:
        nav.append(('#packages', 'Packages'))
        body.append(_packages(result['packages']))
    if result.get('hardening') is not None:
        nav.append(('#hardening', 'System changes'))
        body.append(_hardening(result['hardening']))
    if vuln is not None:
        nav.append(('#coverage', 'Coverage'))
        body.append(_coverage(vuln, result.get('inventory') or {}))
    nav.append(('#limits', 'Limits'))
    body.append('<h2 id="limits">Limits</h2><ul>%s</ul>' % ''.join(
        '<li>%s</li>' % e(t) for t in _LIMITS + list(meta.get('notes') or [])))
    return ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>MacVulCheck report</title><style>%s</style></head><body><nav>%s</nav>'
            '<main>%s</main><script>%s</script></body></html>' % (
                _CSS, ''.join('<a href="%s">%s</a>' % (h, e(t)) for h, t in nav), ''.join(body), _JS))


# ------------------------------------------------------------- JSON / CSV ----
CSV_FIELDS = ['priority', 'cve_id', 'severity', 'cvss_score', 'kev', 'product', 'installed_version',
              'vulnerable_range', 'fixed_in', 'confidence', 'action', 'published', 'nvd_url', 'advisory']


_REPORT_NAME = re.compile(r'^report-(\d{8}-\d{6})(?:-(\d+))?\.json$')


def report_files(out_dir):
    """This tool's JSON reports in out_dir, newest first. Hand-named copies such as
    report-before-reinstall.json are left out, as they would sort above every stamp."""
    found = []
    for path in glob.glob(os.path.join(glob.escape(out_dir), 'report-*.json')):
        m = _REPORT_NAME.match(os.path.basename(path))
        if m:
            found.append(((m.group(1), int(m.group(2) or 1)), path))
    return [path for _key, path in sorted(found, reverse=True)]


def unused_stamp(out_dir, stamp):
    """stamp, or stamp-2, stamp-3... when a run in the same second already took it.
    The JSON name is reserved by creating the file, so two runs starting together
    (the scheduled job and the window, say) cannot both get the same stamp."""
    # Checked again here: the compare with earlier reports can take long enough for a
    # user to swap the folder for a link after the run's first check.
    macutil.refuse_user_links(out_dir)
    name, n = stamp, 1
    while True:
        taken = any(os.path.lexists(os.path.join(out_dir, pattern % name))
                    for pattern in ('report-%s.html', 'report-%s.csv', 'fix-plan-%s.sh'))
        if not taken:
            try:
                os.close(os.open(os.path.join(out_dir, 'report-%s.json' % name),
                                 os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666))
                return name
            except FileExistsError:
                pass
        n += 1
        name = '%s-%d' % (stamp, n)


def _open_findings(result):
    vuln = result.get('vulnerabilities')
    findings = vuln.get('findings') if isinstance(vuln, dict) else None
    return {(f.get('cve_id'), f.get('product')) for f in (findings if isinstance(findings, list) else [])
            if isinstance(f, dict) and isinstance(f.get('cve_id'), str) and isinstance(f.get('product'), str)}


def compare_with_previous(out_dir, result):
    """What changed in the open CVEs since the newest earlier report in out_dir for
    the same Mac and the same kind of run, or None when there is no such report.
    new and closed count a CVE once per program, like the report's "open CVEs"
    total; new_ids lists up to 20 distinct CVE ids, sorted."""
    if result.get('vulnerabilities') is None:
        return None
    meta = result['meta']
    for path in report_files(out_dir):
        old = macutil.load_json_dict(path)
        old_meta = old.get('meta')
        if not isinstance(old_meta, dict) or not isinstance(old.get('vulnerabilities'), dict):
            continue
        # A demo or snapshot run next to a live one would show every CVE as new or gone.
        if (old_meta.get('host'), old_meta.get('mode_note')) != (meta.get('host'), meta.get('mode_note')):
            continue
        before, now = _open_findings(old), _open_findings(result)
        return {'previous': str(old_meta.get('generated') or ''), 'new': len(now - before),
                'closed': len(before - now),
                'new_ids': sorted({cve for cve, _product in now - before})[:20]}
    return None


def since_last_text(change):
    """'Since the check of 2026-12-01 09:30: 3 new open CVEs, 5 closed.'"""
    if not change:
        return ''
    if not change['new'] and not change['closed']:
        return 'No change in open CVEs since the check of %s.' % change['previous']
    return 'Since the check of %s: %s, %d closed.' % (
        change['previous'], plural(change['new'], 'new open CVE'), change['closed'])


def write_html(path, result):
    with macutil.new_file(path, encoding='utf-8') as f:
        f.write(render_html(result))


def write_json(path, result):
    # unused_stamp reserved this name by creating the file; replacing it would free the
    # name for another run until the new file appears, so write into the reserved one
    # when it is still the plain single-link file that was made.
    macutil.refuse_user_links(os.path.dirname(os.path.abspath(path)))
    try:
        fd = os.open(path, os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0) | os.O_NONBLOCK)
    except OSError:
        fd = None
    if fd is not None:
        st = os.fstat(fd)
        if stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size == 0:
            f = os.fdopen(fd, 'w', encoding='utf-8')
        else:
            os.close(fd)
            fd = None
    if fd is None:
        f = macutil.new_file(path, encoding='utf-8')
    with f:
        json.dump(result, f, indent=1, sort_keys=False, default=str)


def _csv_cell(value):
    # NVD descriptions and product names are outside text; a cell that starts like a
    # formula would run as one when the CSV is opened in a spreadsheet.
    if isinstance(value, str) and value[:1] in ('=', '+', '-', '@', '\t', '\r'):
        return "'" + value
    return value


def write_csv(path, result):
    vuln = result.get('vulnerabilities') or {}
    with macutil.new_file(path, encoding='utf-8-sig', newline='') as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS, extrasaction='ignore')
        w.writeheader()
        for row in (vuln.get('findings') or []) + (vuln.get('name_matches') or []):
            w.writerow({k: _csv_cell(v) for k, v in row.items()})
