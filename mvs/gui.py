"""Desktop window for MacVulCheck (tkinter, part of the standard library).

The window only collects choices and shows results. Every check is the same
code the command line runs: macvulnscan.execute(), on a worker thread, with
its progress lines sent to the window instead of a console.
"""
import json
import os
import platform
import queue
import sqlite3
import subprocess
import threading
import time
import traceback
import urllib.request
from datetime import datetime

import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter import font as tkfont

from . import SEVERITY_ORDER, __version__, actions, ai, fix_matrix, hardening, macutil, plural, report, virus_scan
from .cve_fetcher import DB_FILE
from .gui_ai import AiPanel

HERE = macutil.app_home()
REPORTS = os.path.join(HERE, 'reports')
DATA = os.path.join(HERE, 'data')

# The group row sits in the Program column, so the report's longer titles would be cut off.
SHORT_GROUPS = {'Update with Homebrew': 'Homebrew', 'Update through the App Store': 'App Store',
                'Update through Software Update': 'Software Update', 'Update by hand': 'By hand',
                'Matched by name only: check before acting': 'By name only'}

# The left column is as wide as its longest checkbox; a label that wraps to its own
# width would widen the column instead, so these wrap at a fixed width inside it.
LEFT_WRAP = 340

SEV_COLORS = {'Critical': '#a8071a', 'High': '#c2410c', 'Medium': '#946200', 'Low': '#3f6212',
              'Info': '#5d6878', 'Unknown': '#5d6878'}
UI_FONT = 'Helvetica Neue'
MONO_FONT = 'Menlo'
FONT = (UI_FONT, 13)
INK = '#1c2330'  # set on every light-background widget, so dark mode does not draw white on white


def database_status():
    """(records, last update text) for the local CVE database, read without creating it."""
    path = os.path.join(DATA, DB_FILE)
    if not os.path.isfile(path):
        return 0, ''
    try:
        # Unescaped, a '#' or '?' in the folder name cuts the path short.
        db = sqlite3.connect('file:%s?mode=ro' % urllib.request.pathname2url(path), uri=True)
        try:
            count = db.execute('SELECT COUNT(*) FROM cves').fetchone()[0]
            last = db.execute('SELECT MAX(checked_at) FROM sources').fetchone()[0]
        finally:
            db.close()
    except sqlite3.Error:
        return 0, ''
    return count, datetime.fromtimestamp(last).strftime('%Y-%m-%d %H:%M') if last else ''


WINDOW_SETTINGS = 'window_settings.json'


def load_choices(data_dir):
    """The options picked last time (parts, scan, download), or {}."""
    try:
        with open(os.path.join(data_dir, WINDOW_SETTINGS), 'r', encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_choices(data_dir, choices):
    # The VirusTotal key is not kept: it is a secret and the environment can supply it.
    try:
        os.makedirs(data_dir, exist_ok=True)
        with macutil.new_file(os.path.join(data_dir, WINDOW_SETTINGS), encoding='utf-8') as f:
            json.dump(choices, f, indent=1)
    except OSError:
        pass


def latest_report():
    """The newest JSON report in the reports folder, or None."""
    for path in report.report_files(REPORTS):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and isinstance(data.get('meta'), dict):
            return path, data
    return None


def card_figures(result):
    """The figures the summary cards show, from a report result."""
    out = {}
    vuln = result.get('vulnerabilities')
    if vuln is not None:
        found = vuln.get('findings') or []
        counts = report.count_by_severity(found)
        out['vuln'] = {'total': len(found), 'critical': counts['Critical'], 'high': counts['High'],
                       'kev': sum(1 for f in found if f.get('kev')),
                       'products': len([p for p in vuln.get('plan') or [] if p.get('confidence') != 'name'])}
    virus = result.get('virus')
    if virus is not None:
        xp = virus.get('xprotect') or {}
        out['virus'] = {'on': virus_scan.protection_on(virus), 'launch_scans': xp.get('launch_scans') is not False,
                        'unresolved': len(virus.get('findings') or []),
                        'detections': len(virus.get('detections') or [])}
    malware = result.get('malware')
    if malware is not None:
        real = [f for f in malware.get('findings') or [] if f.get('severity') != 'Info']
        out['malware'] = {'leads': len(real),
                          'serious': sum(1 for f in real if f.get('severity') in ('Critical', 'High'))}
    hard = result.get('hardening')
    if hard is not None:
        counts = hardening.summarize(hard)
        out['hardening'] = {k: counts[k] for k in ('fail', 'warn', 'pass')}
    return out


def findings_rows(result):
    """Everything besides CVEs that needs a look, as (severity, area, finding, detail, what to do,
    action for the Run and Open buttons)."""
    rows = []
    for f in (result.get('virus') or {}).get('findings') or []:
        rows.append((f['severity'], 'Virus', f['title'], f.get('detail') or '', f.get('fix') or '',
                     actions.virus_action(f)))
    for f in (result.get('malware') or {}).get('findings') or []:
        if f['severity'] != 'Info':
            rows.append((f['severity'], f.get('category') or 'Malware', f['title'],
                         f.get('detail') or '', f.get('fix') or '', actions.malware_action(f)))
    for f in (result.get('packages') or {}).get('findings') or []:
        rows.append((f['severity'], 'Package', '%s %s: %s' % (f['package'], f['version'], f['summary'] or f['id']),
                     '%s%s (%s, %s)' % (f['id'], ' / ' + ', '.join(f['cves']) if f['cves'] else '',
                                        f['ecosystem'], f['location']),
                     f['action'], actions.package_action(f)))
    for h in result.get('hardening') or []:
        if h['status'] in ('fail', 'warn'):
            how = list(h.get('steps') or [])
            # A command that only opens System Settings is what the Open button does.
            shell = [c for c in h.get('commands') or [] if not c.startswith('open "')]
            if shell:
                how.append('Terminal: %s' % shell[0])
            if h.get('caution'):
                how.append('Note: %s' % h['caution'])
            # Same severity as the report; the Area column says which ones are only suggested.
            rows.append((h['severity'], 'Setting' if h['status'] == 'fail' else 'Suggested',
                         # State first: a cut-off "FileVault is on (now: ..." reads as all clear.
                         'Now: %s. Goal: %s' % ((h['current'] or '').rstrip('.'), h['title']),
                         h.get('why') or '', '\n'.join(how), actions.setting_action(h)))
    # A suggestion is advice, so it ranks with the Low findings whatever its own severity.
    rows.sort(key=lambda r: SEVERITY_ORDER.get('Low' if r[1] == 'Suggested' else r[0], 9))
    return rows


def wrapping_label(parent, text='', textvariable=None, style='Dim.TLabel', min_width=120, wraplength=0):
    """A label that wraps to its current width; a fixed wraplength clips or overflows.
    wraplength only sets the first layout, before the label has a width of its own."""
    label = ttk.Label(parent, text=text, textvariable=textvariable, style=style, justify='left',
                      wraplength=wraplength)
    label.bind('<Configure>', lambda e: label.configure(wraplength=max(e.width - 4, min_width)))
    return label


def took_text(seconds):
    """'45 s' or '3 min 12 s'."""
    seconds = int(round(seconds))
    return '%d s' % seconds if seconds < 60 else '%d min %d s' % divmod(seconds, 60)


def notify(text):
    """A macOS notification; text is always our own, never from a scan."""
    try:
        subprocess.Popen([macutil.tool('osascript'), '-e', 'display notification "%s" with title "MacVulCheck"' % text],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        pass


def open_path(path):
    if path and os.path.exists(path):
        subprocess.Popen([macutil.tool('open'), path])
        return True
    return False


def open_in_editor(path):
    # Opening a .sh with its default app can run it in Terminal; a fix script
    # must be read before it is run, so it goes to TextEdit.
    if path and os.path.exists(path):
        subprocess.Popen([macutil.tool('open'), '-e', path])
        return True
    return False


def group_row_colors(widget):
    """Header-row colours for the plan list. The list itself follows the
    system appearance, so a fixed light band showed as a white bar in dark mode."""
    try:
        widget.winfo_rgb('systemWindowBackgroundColor3')  # macOS Tk 8.6.11 and later
        return {'background': 'systemWindowBackgroundColor3', 'foreground': 'systemLabelColor'}
    except tk.TclError:
        return {'background': '#eef1f5', 'foreground': '#1f2937'}


class App:
    wrapping_label = staticmethod(wrapping_label)  # for the AI tab, which cannot import this module

    def __init__(self, root):
        self.root = root
        self.events = queue.Queue()
        self.running = False
        self.paths = {}
        self.result = None
        self.all_command = ''
        root.title('MacVulCheck %s' % __version__)
        root.geometry('1180x780')
        # Below this the left column's Run button or the tab names do not fit.
        root.minsize(1060, 760)
        # A '*Font' option would override every ttk style's own font.
        for name in ('TkDefaultFont', 'TkTextFont', 'TkMenuFont', 'TkHeadingFont'):
            tkfont.nametofont(name).configure(family=FONT[0], size=FONT[1])
        style = ttk.Style(root)
        style.configure('Title.TLabel', font=(UI_FONT, 19, 'bold'))
        style.configure('Dim.TLabel', foreground='#5d6878')
        style.configure('Big.TLabel', font=(UI_FONT, 25, 'bold'))
        style.configure('CardTitle.TLabel', font=(UI_FONT, 13, 'bold'))
        style.configure('Run.TButton', font=(UI_FONT, 14, 'bold'), padding=(10, 8))
        style.configure('Treeview', rowheight=24)
        self._build()
        self._restore_choices(load_choices(DATA))
        root.protocol('WM_DELETE_WINDOW', self.on_close)
        self._bind_keys()
        self.refresh_database_label()
        # Why Run is refused for the result on screen, or '' when its commands are for this Mac.
        self.run_refusal = ''
        last = latest_report()
        if last:
            self.show_result(last[1], self._paths_for(last[0]))
            # Commands shown from a file on disk are not run: anything that can write
            # the reports folder could have changed them.
            self.run_refusal = ('This is the last check, read back from its report file. Press Run check '
                                'first: commands run only from a check made in this window.')
            self.status.set('Showing the last check, from %s.' % last[1]['meta'].get('generated', '?'))
        else:
            self.status.set('No check has run yet. Choose what to check and press Run check.')
        root.after(100, self.pump)

    def _bind_keys(self):
        # Tk's focus calls still name a widget while another app is in front; these events do not lie.
        self.active = True
        # bind_all, so moving to the Explain window counts as staying in the app.
        top = (tk.Tk, tk.Toplevel)
        self.root.bind_all('<Activate>', lambda e: setattr(self, 'active', True)
                           if isinstance(e.widget, top) else None, add='+')
        self.root.bind_all('<Deactivate>', lambda e: setattr(self, 'active', False)
                           if isinstance(e.widget, top) else None, add='+')
        # Command-R runs the check and Command-1 to 5 pick a tab, as in other Mac apps.
        self.root.bind_all('<Command-r>', lambda e: self.run_check())
        self.root.bind_all('<Command-o>', lambda e: self.open_file('html'))
        for i in range(5):
            self.root.bind_all('<Command-Key-%d>' % (i + 1), lambda e, i=i: self.tabs.select(i))

    # ---------------------------------------------------------------- layout --
    def _build(self):
        top = ttk.Frame(self.root, padding=(16, 12, 16, 4))
        top.pack(fill='x')
        ttk.Label(top, text='MacVulCheck', style='Title.TLabel').pack(side='left')
        ttk.Label(top, text='   %s' % platform.node().split('.')[0],
                  style='Dim.TLabel').pack(side='left', pady=(6, 0))

        # The status bar is packed before the body so a short window never pushes it out.
        bottom = ttk.Frame(self.root, padding=(16, 0, 16, 10))
        bottom.pack(side='bottom', fill='x')
        body = ttk.Frame(self.root, padding=(16, 8, 16, 12))
        body.pack(fill='both', expand=True)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)
        self._build_options(body)
        self.tabs = ttk.Notebook(body)
        self.tabs.grid(row=0, column=1, sticky='nsew', padx=(14, 0))
        self._build_summary()
        self._build_plan()
        self._build_findings()
        self._build_log()
        self.ai = AiPanel(self, DATA, FONT)

        self.progress = ttk.Progressbar(bottom, mode='determinate', length=220)
        self.progress.pack(side='left')
        self.status = tk.StringVar()
        ttk.Label(bottom, textvariable=self.status, style='Dim.TLabel').pack(side='left', padx=10)

    def _build_options(self, parent):
        left = ttk.Frame(parent, width=300)
        left.grid(row=0, column=0, sticky='ns')
        self.option_widgets = []
        # Packed first from the bottom, so a short window clips the options, never the Run button.
        run_row = ttk.Frame(left)
        run_row.pack(side='bottom', fill='x')

        box = ttk.LabelFrame(left, text='Check', padding=10)
        box.pack(fill='x')
        self.parts = {}
        for key, label in (('vulnerabilities', 'Software vulnerabilities (CVEs)'),
                           ('virus', 'Virus protection (XProtect)'),
                           ('malware', 'Signs of malware'),
                           ('hardening', 'macOS settings')):
            var = tk.BooleanVar(value=True)
            w = ttk.Checkbutton(box, text=label, variable=var)
            w.pack(anchor='w', pady=1)
            self.parts[key] = var
            self.option_widgets.append(w)
        # Off by default: the lookup sends package names and versions to osv.dev.
        self.packages = tk.BooleanVar(value=False)
        w = ttk.Checkbutton(box, text='Python/Node packages (osv.dev)', variable=self.packages)
        w.pack(anchor='w', pady=1)
        self.option_widgets.append(w)

        box = ttk.LabelFrame(left, text='ClamAV scan', padding=10)
        box.pack(fill='x', pady=(10, 0))
        self.scan = tk.StringVar(value='')
        self.has_clamav = bool(virus_scan.find_clamscan())
        self.scan_buttons = []
        for value, label in (('', 'No scan'), ('quick', 'Quick scan (minutes)'),
                             ('full', 'Full scan (an hour or more)'), ('custom', 'One folder:')):
            w = ttk.Radiobutton(box, text=label, value=value, variable=self.scan,
                                command=self._scan_changed)
            w.pack(anchor='w', pady=1)
            self.option_widgets.append(w)
            if value:
                self.scan_buttons.append(w)
        row = ttk.Frame(box)
        row.pack(fill='x', pady=(2, 0))
        self.scan_path = tk.StringVar(value=os.path.join(os.path.expanduser('~'), 'Downloads'))
        self.scan_entry = ttk.Entry(row, textvariable=self.scan_path, width=20)
        self.scan_entry.pack(side='left', fill='x', expand=True)
        self.scan_browse = ttk.Button(row, text='...', width=3, command=self.pick_folder)
        self.scan_browse.pack(side='left', padx=(4, 0))
        self._scan_changed()
        if not self.has_clamav:
            ttk.Label(box, text='Needs ClamAV: brew install clamav', style='Dim.TLabel',
                      wraplength=LEFT_WRAP, justify='left').pack(anchor='w', pady=(4, 0))

        box = ttk.LabelFrame(left, text='CVE data', padding=10)
        box.pack(fill='x', pady=(10, 0))
        self.update_db = tk.BooleanVar(value=True)
        w = ttk.Checkbutton(box, text='Download updates first', variable=self.update_db)
        w.pack(anchor='w')
        self.option_widgets.append(w)
        self.db_label = tk.StringVar()
        ttk.Label(box, textvariable=self.db_label, style='Dim.TLabel', wraplength=LEFT_WRAP,
                  justify='left').pack(anchor='w', pady=(4, 0))

        box = ttk.LabelFrame(left, text='VirusTotal API key (optional, sends file hashes only)', padding=10)
        box.pack(fill='x', pady=(10, 0))
        self.vt_key = tk.StringVar(value=os.environ.get('VT_API_KEY', ''))
        w = ttk.Entry(box, textvariable=self.vt_key, show='*', width=24)
        w.pack(fill='x')
        self.option_widgets.append(w)

        self.run_button = ttk.Button(run_row, text='Run check  \u2318R', style='Run.TButton', command=self.run_check)
        self.run_button.pack(fill='x', pady=(14, 4))
        self.demo_button = ttk.Button(run_row, text='Try it on sample data', command=self.run_demo)
        self.demo_button.pack(fill='x')

    def choices(self):
        return {'parts': {k: bool(v.get()) for k, v in self.parts.items()}, 'scan': self.scan.get(),
                'scan_path': self.scan_path.get(), 'update_db': bool(self.update_db.get()),
                'packages': bool(self.packages.get())}

    def _restore_choices(self, saved):
        for key, value in (saved.get('parts') or {}).items():
            if key in self.parts and isinstance(value, bool):
                self.parts[key].set(value)
        if saved.get('scan') in ('', 'quick', 'full', 'custom'):
            self.scan.set(saved['scan'])
        if isinstance(saved.get('scan_path'), str) and saved['scan_path']:
            self.scan_path.set(saved['scan_path'])
        if isinstance(saved.get('update_db'), bool):
            self.update_db.set(saved['update_db'])
        if isinstance(saved.get('packages'), bool):
            self.packages.set(saved['packages'])
        self._scan_changed()

    def _scan_changed(self):
        # Without ClamAV a scan choice only ends in "not installed", so it cannot be picked.
        if not self.has_clamav:
            self.scan.set('')
            for w in self.scan_buttons:
                w.configure(state='disabled')
        state = 'normal' if self.scan.get() == 'custom' and not self.running else 'disabled'
        self.scan_entry.configure(state=state)
        self.scan_browse.configure(state=state)

    def _build_summary(self):
        tab = self.summary_tab = ttk.Frame(self.tabs, padding=12)
        self.tabs.add(tab, text='Summary')
        self.heading = tk.StringVar()
        wrapping_label(tab, textvariable=self.heading, min_width=200).pack(anchor='w', fill='x')
        cards = ttk.Frame(tab)
        cards.pack(fill='x', pady=(8, 10))
        self.cards = {}
        for i, (key, title) in enumerate((('vuln', 'Software'), ('virus', 'XProtect'),
                                          ('malware', 'Malware'), ('hardening', 'Settings'))):
            cards.columnconfigure(i, weight=1, uniform='card')
            card = ttk.LabelFrame(cards, padding=(12, 6))
            card.grid(row=0, column=i, sticky='nsew', padx=(0 if i == 0 else 8, 0))
            ttk.Label(card, text=title, style='CardTitle.TLabel').pack(anchor='w')
            big = ttk.Label(card, text='-', style='Big.TLabel')
            big.pack(anchor='w')
            small = wrapping_label(card, text='not checked', min_width=80, wraplength=230)
            small.pack(anchor='w', fill='x')
            self.cards[key] = (big, small)

        # Packed before the list, so tall cards in a short window squeeze the
        # list rather than push the buttons off the bottom.
        buttons = ttk.Frame(tab)
        buttons.pack(side='bottom', fill='x', pady=(10, 0))
        ttk.Label(tab, text='Do these first', style='CardTitle.TLabel').pack(anchor='w', pady=(4, 2))
        frame = ttk.Frame(tab)
        frame.pack(fill='both', expand=True)
        self.todo = tk.Text(frame, width=1, height=4, wrap='word', relief='flat', padx=8, pady=6, font=FONT,
                            background='#ffffff', foreground=INK, borderwidth=1, highlightthickness=1,
                            highlightbackground='#dfe3ea', cursor='arrow')
        scroll = ttk.Scrollbar(frame, command=self.todo.yview)
        self.todo.configure(yscrollcommand=scroll.set, state='disabled')
        self.todo.pack(side='left', fill='both', expand=True)
        scroll.pack(side='left', fill='y')
        for sev, color in SEV_COLORS.items():
            self.todo.tag_configure(sev, foreground=color, font=(UI_FONT, 13, 'bold'))
        self.todo.tag_configure('how', foreground='#5d6878', lmargin1=24, lmargin2=24)
        self.todo.tag_configure('what', lmargin2=24)

        self.open_report = ttk.Button(buttons, text='Open report',
                                      command=lambda: self.open_file('html'))
        self.open_report.pack(side='left')
        self.open_script = ttk.Button(buttons, text='Read fix script',
                                      command=lambda: self.open_file('sh'))
        self.open_script.pack(side='left', padx=8)
        self.copy_all_summary = ttk.Button(buttons, text='Copy updates', state='disabled',
                                           command=lambda: self.copy_all(self.copy_all_summary))
        self.copy_all_summary.pack(side='right')
        ttk.Button(buttons, text='Reports folder',
                   command=lambda: (os.makedirs(REPORTS, exist_ok=True), open_path(REPORTS))).pack(side='left')

    def _tree(self, parent, columns, height=10, expand=True):
        frame = ttk.Frame(parent)
        frame.pack(fill='both' if expand else 'x', expand=expand)
        tree = ttk.Treeview(frame, columns=[c[0] for c in columns], show='headings', selectmode='browse',
                            height=height)
        for key, label, width, stretch in columns:
            tree.heading(key, text=label, anchor='w')
            tree.column(key, width=width, stretch=stretch, anchor='w')
        scroll = ttk.Scrollbar(frame, command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        tree.pack(side='left', fill='both', expand=True)
        scroll.pack(side='left', fill='y')
        for sev, color in SEV_COLORS.items():
            tree.tag_configure(sev, foreground=color)
        return tree

    def _build_plan(self):
        tab = self.plan_tab = ttk.Frame(self.tabs, padding=12)
        self.tabs.add(tab, text='Fix plan')
        wrapping_label(tab, 'One update usually closes many CVEs. Select a program to see how to update it.'
                       ).pack(anchor='w', fill='x', pady=(0, 6))
        # Fixed columns sum to 385 so all six, and their headings, fit the minimum window width.
        self.plan_tree = self._tree(tab, [('product', 'Program', 170, True), ('installed', 'Installed', 85, False),
                                          ('target', 'Update to', 100, False), ('cves', 'CVEs', 50, False),
                                          ('worst', 'Worst', 70, False), ('kev', 'Exploited', 80, False)],
                                    height=7, expand=False)
        self.plan_tree.tag_configure('group', font=(UI_FONT, 13, 'bold'), **group_row_colors(self.root))

        detail = ttk.Frame(tab)
        detail.pack(fill='x', pady=(6, 0))
        self.plan_detail = tk.Text(detail, width=1, height=5, wrap='word', relief='flat', padx=8, pady=6, font=FONT,
                                   background='#f6f7f9', foreground=INK, borderwidth=0)
        self.plan_detail.pack(side='left', fill='x', expand=True)
        detail_scroll = ttk.Scrollbar(detail, command=self.plan_detail.yview)
        self.plan_detail.configure(yscrollcommand=detail_scroll.set)
        detail_scroll.pack(side='left', fill='y')
        self.plan_detail.configure(state='disabled')
        side = ttk.Frame(detail)
        side.pack(side='left', padx=(8, 0), anchor='n')
        self.copy_one_button = ttk.Button(side, text='Copy command', state='disabled',
                                          command=self.copy_plan_command)
        self.copy_one_button.grid(row=0, column=0, sticky='ew')
        self.run_one_button = ttk.Button(side, text='Run in Terminal', state='disabled',
                                         command=self.run_plan)
        self.run_one_button.grid(row=0, column=1, sticky='ew', padx=(6, 0))
        self.open_one_button = ttk.Button(side, text='Open', state='disabled', command=self.open_plan)
        self.open_one_button.grid(row=1, column=0, sticky='ew', pady=(6, 0))
        self.explain_plan_button = ttk.Button(side, text='Explain (AI)', state='disabled',
                                              command=self.explain_plan)
        self.explain_plan_button.grid(row=1, column=1, sticky='ew', padx=(6, 0), pady=(6, 0))
        self.plan_tree.bind('<<TreeviewSelect>>', self.plan_selected)
        self.plan_tree.bind('<Double-1>', self.copy_plan_command)
        self.plan_tree.bind('<Return>', self.copy_plan_command)
        self.plan_rows = {}

        # Packed from the bottom first, so a short window squeezes the Commands list, not this box.
        combined = ttk.LabelFrame(tab, text='Update everything Homebrew can, in one command', padding=(10, 6))
        combined.pack(side='bottom', fill='x', pady=(8, 0))
        ttk.Label(tab, text='Commands', style='CardTitle.TLabel').pack(anchor='w', pady=(8, 2))
        holder = ttk.Frame(tab)
        holder.pack(fill='both', expand=True)
        self.cmd_canvas = tk.Canvas(holder, highlightthickness=1, highlightbackground='#dfe3ea',
                                    background='#ffffff', height=120)
        scroll = ttk.Scrollbar(holder, command=self.cmd_canvas.yview)
        self.cmd_canvas.configure(yscrollcommand=scroll.set)
        self.cmd_canvas.pack(side='left', fill='both', expand=True)
        scroll.pack(side='left', fill='y')
        self.cmd_list = tk.Frame(self.cmd_canvas, background='#ffffff')
        window = self.cmd_canvas.create_window((0, 0), window=self.cmd_list, anchor='nw')
        self.cmd_list.bind('<Configure>', lambda e: self.cmd_canvas.configure(
            scrollregion=self.cmd_canvas.bbox('all')))
        self.cmd_canvas.bind('<Configure>', lambda e: self.cmd_canvas.itemconfigure(window, width=e.width))
        self.cmd_canvas.bind('<MouseWheel>', self._wheel)
        self.cmd_list.bind('<MouseWheel>', self._wheel)

        row = ttk.Frame(combined)
        row.pack(fill='x')
        self.all_text = tk.Text(row, width=1, height=2, wrap='char', relief='flat', padx=6, pady=4,
                                font=(MONO_FONT, 12), background='#f6f7f9', foreground=INK, borderwidth=0)
        self.all_text.pack(side='left', fill='x', expand=True)
        self.all_text.configure(state='disabled')
        buttons = ttk.Frame(row)
        buttons.pack(side='left', padx=(8, 0), anchor='n')
        self.copy_all_button = ttk.Button(buttons, text='Copy all', command=self.copy_all)
        self.copy_all_button.pack(fill='x')
        self.run_all_button = ttk.Button(buttons, text='Run all', command=self.run_all)
        self.run_all_button.pack(fill='x', pady=(6, 0))
        self.all_note = tk.StringVar()
        # A fixed wraplength wider than the tab pushes the Copy all and Run all buttons out of view.
        wrapping_label(combined, textvariable=self.all_note, min_width=200,
                       wraplength=500).pack(anchor='w', fill='x', pady=(4, 0))

    def _build_findings(self):
        tab = self.findings_tab = ttk.Frame(self.tabs, padding=12)
        self.tabs.add(tab, text='Other findings')
        wrapping_label(tab, 'Antivirus detections, malware leads and settings worth changing. '
                            'Select a row to see what to do.').pack(anchor='w', fill='x', pady=(0, 6))
        self.find_tree = self._tree(tab, [('sev', 'Severity', 90, False), ('area', 'Area', 120, False),
                                          ('finding', 'Finding', 600, True)])
        holder = ttk.Frame(tab)
        holder.pack(fill='x', pady=(8, 0))
        self.find_detail = tk.Text(holder, width=1, height=7, wrap='word', relief='flat', padx=8, pady=6, font=FONT,
                                   background='#f6f7f9', foreground=INK, borderwidth=0)
        self.find_detail.pack(side='left', fill='x', expand=True)
        find_scroll = ttk.Scrollbar(holder, command=self.find_detail.yview)
        self.find_detail.configure(yscrollcommand=find_scroll.set)
        find_scroll.pack(side='left', fill='y')
        self.find_detail.tag_configure('head', font=(UI_FONT, 13, 'bold'))
        self.find_detail.configure(state='disabled')
        row = ttk.Frame(tab)
        row.pack(fill='x', pady=(6, 0))
        self.run_find_button = ttk.Button(row, text='Run fix', state='disabled', command=self.run_finding)
        self.run_find_button.pack(side='left')
        self.open_find_button = ttk.Button(row, text='Open', state='disabled', command=self.open_finding)
        self.open_find_button.pack(side='left', padx=(6, 0))
        self.explain_find_button = ttk.Button(row, text='Explain (AI)', state='disabled',
                                              command=self.explain_finding)
        self.explain_find_button.pack(side='left', padx=(6, 0))
        self.find_tree.bind('<<TreeviewSelect>>', self.finding_selected)
        self.find_tree.bind('<Double-1>', lambda e: self.open_finding())
        self.find_tree.bind('<Return>', lambda e: self.open_finding())
        self.find_rows = {}
        self.find_actions = {}

    def _build_log(self):
        tab = self.log_tab = ttk.Frame(self.tabs, padding=12)
        self.tabs.add(tab, text='Progress')
        frame = ttk.Frame(tab)
        frame.pack(fill='both', expand=True)
        self.log = tk.Text(frame, wrap='none', width=1, font=(MONO_FONT, 13), relief='flat', padx=8, pady=6,
                           background='#ffffff', foreground=INK, borderwidth=1, highlightthickness=1,
                           highlightbackground='#dfe3ea')
        scroll = ttk.Scrollbar(frame, command=self.log.yview)
        self.log.configure(yscrollcommand=scroll.set, state='disabled')
        self.log.pack(side='left', fill='both', expand=True)
        scroll.pack(side='left', fill='y')

    # --------------------------------------------------------------- helpers --
    @staticmethod
    def _set_text(widget, chunks):
        widget.configure(state='normal')
        widget.delete('1.0', 'end')
        for text, tag in chunks:
            widget.insert('end', text, tag or ())
        widget.configure(state='disabled')

    def refresh_database_label(self):
        count, last = database_status()
        if count:
            self.db_label.set('%s records on this Mac, updated %s.' % ('{:,}'.format(count), last or 'never'))
        else:
            self.db_label.set('Not downloaded yet. The first check downloads about 250 MB '
                              'and takes a few minutes.')

    @staticmethod
    def _paths_for(json_path):
        stem = json_path[:-len('.json')]
        paths = {'json': json_path, 'html': stem + '.html'}
        script = os.path.join(os.path.dirname(json_path),
                              'fix-plan-%s.sh' % os.path.basename(stem)[len('report-'):])
        if os.path.exists(script):
            paths['sh'] = script
        return paths

    def pick_folder(self):
        folder = filedialog.askdirectory(initialdir=self.scan_path.get() or os.path.expanduser('~'))
        if folder:
            self.scan_path.set(os.path.normpath(folder))

    # ------------------------------------------------------------------- run --
    def run_check(self):
        if self.running:  # Command-R while a check runs
            return
        if not any(v.get() for v in self.parts.values()):
            messagebox.showinfo('MacVulCheck', 'Choose at least one thing to check.')
            return
        argv = ['--out', REPORTS]
        argv += ['--skip=%s' % k for k, v in self.parts.items() if not v.get()]
        if self.packages.get():
            argv.append('--packages')
        if self.scan.get():
            argv += ['--scan', self.scan.get()]
            if self.scan.get() == 'custom':
                path = self.scan_path.get().strip()
                if not os.path.exists(path):
                    messagebox.showerror('MacVulCheck', 'That folder does not exist:\n%s' % path)
                    return
                argv += ['--scan-path', path]
        if not self.update_db.get():
            if self.parts['vulnerabilities'].get() and not database_status()[0] and not messagebox.askokcancel(
                    'MacVulCheck', 'There is no CVE data on this Mac yet and "Download updates first" is off, '
                                   'so software versions cannot be checked.\n\nRun the other checks anyway?'):
                return
            argv.append('--no-network')
        if self.vt_key.get().strip():
            argv += ['--vt-key', self.vt_key.get().strip()]
        save_choices(DATA, self.choices())
        self.start(argv)

    def run_demo(self):
        self.start(['--demo', '--out', os.path.join(REPORTS, 'sample')])

    def start(self, argv):
        if self.running:
            return
        self.running = True
        for w in self.option_widgets + [self.run_button, self.demo_button]:
            w.configure(state='disabled')
        self._scan_changed()
        self._set_text(self.log, [])
        self.tabs.select(self.log_tab)
        self.progress.configure(mode='indeterminate')
        self.progress.start(12)
        self.status.set('Checking...')
        self.started = time.monotonic()
        threading.Thread(target=self.work, args=(argv,), daemon=True).start()

    def work(self, argv):
        import macvulnscan
        macvulnscan.say = lambda text='': self.events.put(('line', str(text)))
        try:
            args = macvulnscan.parse_args(argv)
            outcome = macvulnscan.execute(args)
            self.events.put(('done', outcome))
        except SystemExit:
            self.events.put(('error', 'The options were not accepted.'))
        except Exception as e:  # shown in the window instead of lost with no console
            self.events.put(('line', traceback.format_exc()))
            self.events.put(('error', str(e) or e.__class__.__name__))

    def pump(self):
        try:
            while True:
                kind, value = self.events.get_nowait()
                if kind == 'line':
                    self.log.configure(state='normal')
                    self.log.insert('end', value + '\n')
                    self.log.see('end')
                    self.log.configure(state='disabled')
                    if value.strip():
                        self.status.set(value.strip()[:120])
                else:
                    self.finish(kind, value)
        except queue.Empty:
            pass
        self.root.after(100, self.pump)

    def finish(self, kind, value):
        self.running = False
        self.progress.stop()
        # An indeterminate bar keeps drawing its moving block after stop().
        self.progress.configure(mode='determinate', value=0)
        for w in self.option_widgets + [self.run_button, self.demo_button]:
            w.configure(state='normal')
        self._scan_changed()
        self.refresh_database_label()
        if kind == 'error' or value is None:
            self.status.set('The check failed: %s' % (value or 'this Mac cannot be checked'))
            messagebox.showerror('MacVulCheck', 'The check failed.\n\n%s\n\nThe Progress tab has details.'
                                 % (value or 'This Mac cannot be checked.'))
            return
        self.show_result(value['result'], value['paths'])
        self.run_refusal = ('This result is from sample data, not this Mac, so its commands are not run here.'
                            if (value['result'].get('meta') or {}).get('mode_note') else '')
        self.tabs.select(self.summary_tab)
        took = took_text(time.monotonic() - self.started)
        self.status.set('Done in %s. Reports saved in %s' % (took, os.path.dirname(value['paths']['html'])))
        # A full check takes minutes, so people switch away; tell them when it is done.
        if not self.active:
            notify('The check finished in %s.' % took)

    # ---------------------------------------------------------------- results --
    def show_result(self, result, paths):
        self.result, self.paths = result, paths
        self._show_summary(result, paths)
        self._show_plan(result)
        self._show_findings(result)
        self.ai.show_unknown(result)

    def _show_summary(self, result, paths):
        meta = result.get('meta') or {}
        self.heading.set('%s, %s. Checked %s.%s%s' % (
            meta.get('host', ''), meta.get('os_label', ''), meta.get('generated', ''),
            '  ' + meta['mode_note'] if meta.get('mode_note') else '',
            '  ' + report.since_last_text(meta['since_last']) if meta.get('since_last') else ''))
        s = card_figures(result)
        self._card('vuln', s.get('vuln'), lambda v: (
            str(v['total']), '%d critical, %d high in %s%s' % (
                v['critical'], v['high'], plural(v['products'], 'program'),
                '\n%d exploited in real attacks' % v['kev'] if v['kev'] else ''),
            'Critical' if v['critical'] or v['kev'] else 'High' if v['high'] else 'Low'))
        self._card('virus', s.get('virus'), lambda v: (
            'On' if v['on'] else 'Off', '%s\n%s on record, %d unresolved' % (
                'XProtect checks files when they open' if v['launch_scans'] else 'XProtect launch scans OFF',
                plural(v['detections'], 'detection'), v['unresolved']),
            # The colour answers "is it on?", as in the HTML report; an
            # unresolved detection is in the text and leads "Do these first".
            'Critical' if not v['on'] else 'Low'))
        self._card('malware', s.get('malware'), lambda v: (
            str(v['leads']), '%s to review, %d serious' % ('lead' if v['leads'] == 1 else 'leads', v['serious']),
            'High' if v['serious'] else 'Medium' if v['leads'] else 'Low'))
        self._card('hardening', s.get('hardening'), lambda v: (
            str(v['fail']), 'to fix\n%d suggested, %d fine' % (v['warn'], v['pass']),
            'High' if v['fail'] else 'Low'))

        chunks = []
        for i, (sev, what, how) in enumerate(report.first_steps(result, limit=10), 1):
            chunks += [('%d. ' % i, None), ('%s  ' % sev, sev), (what + '\n', 'what')]
            if how:
                chunks.append((how + '\n', 'how'))
            chunks.append(('\n', None))
        self._set_text(self.todo, chunks or [('Nothing urgent was found.', None)])
        self.open_report.configure(state='normal' if os.path.exists(paths.get('html', '')) else 'disabled')
        self.open_script.configure(state='normal' if paths.get('sh') else 'disabled')

    def _show_plan(self, result):
        self.plan_tree.delete(*self.plan_tree.get_children())
        self.plan_rows = {}
        plan = (result.get('vulnerabilities') or {}).get('plan') or []
        groups = fix_matrix.plan_groups(plan)
        for title, entries in groups:
            self.plan_tree.insert('', 'end', tags=('group',),
                                  values=('%s (%d)' % (SHORT_GROUPS.get(title, title), len(entries)),))
            for p in entries:
                iid = self.plan_tree.insert('', 'end', tags=(p['worst_severity'],), values=(
                    '    ' + p['product'], p['installed_version'], p['target_version'] or 'current release',
                    p['cve_count'], p['worst_severity'], p['kev_count'] or ''))
                self.plan_rows[iid] = p
        if self.plan_rows:
            empty = 'Select a program above.'
        elif result.get('vulnerabilities') is None:
            empty = 'Software vulnerabilities were not checked in this run.'
        else:
            empty = 'No known vulnerabilities in the installed versions.'
        self._set_text(self.plan_detail, [(empty, None)])
        for b in (self.copy_one_button, self.run_one_button, self.open_one_button, self.explain_plan_button):
            b.configure(state='disabled')
        self.open_one_button.configure(text='Open')
        self._fill_commands(groups)
        self.tabs.tab(self.plan_tab, text='Fix plan (%d)' % len([p for p in plan if p.get('confidence') != 'name'])
                      if plan else 'Fix plan')

        self.plan = plan
        self.all_command = fix_matrix.combined_command(plan)
        self._set_text(self.all_text, [(self.all_command or 'Nothing to update with Homebrew.', None)])
        for b in (self.copy_all_button, self.run_all_button, self.copy_all_summary):
            b.configure(state='normal' if self.all_command else 'disabled')
        count = len(fix_matrix.brew_steps(plan))
        rest = [p['product'] for p in plan if p.get('method') != 'brew' and p.get('confidence') != 'name']
        note = []
        if count:
            # Two lines at most: a longer note pushes the Commands list out of a short window.
            note.append('Updates %s. Apps that are open may ask to be quit first.' % plural(count, 'program'))
        if rest:
            note.append('%s more %s another way (see above).' % (
                len(rest), 'updates' if len(rest) == 1 else 'update'))
        self.all_note.set(' '.join(note))

    def _show_findings(self, result):
        self.find_tree.delete(*self.find_tree.get_children())
        self.find_rows = {}
        self.find_actions = {}
        for sev, area, finding, detail, how, action in findings_rows(result):
            iid = self.find_tree.insert('', 'end', tags=(sev,), values=(sev, area, finding))
            self.find_rows[iid] = (finding, detail, how)
            self.find_actions[iid] = action
        self.tabs.tab(self.findings_tab, text='Other findings (%d)' % len(self.find_rows)
                      if self.find_rows else 'Other findings')
        if self.find_rows:
            empty = 'Select a finding above.'
        elif all(result.get(k) is None for k in ('virus', 'malware', 'hardening')):
            empty = 'Antivirus, malware and settings were not checked in this run.'
        else:
            empty = 'Nothing found.'
        self._set_text(self.find_detail, [(empty, None)])
        for b in (self.run_find_button, self.open_find_button, self.explain_find_button):
            b.configure(state='disabled')
        self.run_find_button.configure(text='Run fix')
        self.open_find_button.configure(text='Open')

    def _card(self, key, data, fmt):
        big, small = self.cards[key]
        if data is None:
            big.configure(text='-', foreground='#5d6878')
            small.configure(text='not checked')
            return
        value, text, sev = fmt(data)
        big.configure(text=value, foreground=SEV_COLORS[sev])
        small.configure(text=text)

    def plan_selected(self, _event=None):
        sel = self.plan_tree.selection()
        if not sel:
            # Rebuilding the list after a new result clears the selection and
            # fires this event late; the result's own text must stay.
            return
        p = self.plan_rows.get(sel[0])
        if not p:  # a group heading: leave no buttons live from the row picked before
            self._set_text(self.plan_detail, [('Select a program above.', None)])
            for b in (self.copy_one_button, self.run_one_button, self.open_one_button, self.explain_plan_button):
                b.configure(state='disabled')
            return
        chunks = [('- %s\n' % s, None) for s in p.get('steps') or []]
        chunks.append(('CVEs: %s' % ', '.join(p.get('cves') or []), None))
        self._set_text(self.plan_detail, chunks)
        self.copy_one_button.configure(state='normal' if p.get('command') else 'disabled')
        self._show_action(actions.plan_action(p), self.run_one_button, self.open_one_button, 'Run in Terminal')
        self.explain_plan_button.configure(state='normal')

    @staticmethod
    def _show_action(action, run_button, open_button, run_label):
        run_button.configure(state='normal' if action['run'] else 'disabled',
                             text=run_label + (' (sudo)' if action['run'] and action['admin'] else ''))
        open_button.configure(state='normal' if action['open'] else 'disabled',
                              text=action['open'][0] if action['open'] else 'Open')

    def run_action(self, title, action):
        """Show exactly what will run, then start it in a Terminal window."""
        if self.run_refusal:
            messagebox.showinfo('Run: %s' % title, self.run_refusal)
            return
        steps = action['run']
        if len(steps) == 1:
            lines = [steps[0][1]]
        else:
            lines = ['- %s: %s' % (label, command) for label, command in steps[:12]]
        if len(steps) > 12:
            # The Terminal window prints each full command before it runs it.
            lines.append('... and %d more' % (len(steps) - 12))
        text = 'This runs in a Terminal window:\n\n%s' % '\n'.join(lines)
        if action['admin']:
            text += '\n\nsudo asks for your password in that window.'
        if action.get('caution'):
            text += '\n\nNote: %s' % action['caution']
        text += '\n\nThe window stays open so you can read the result.'
        if not messagebox.askokcancel('Run: %s' % title, text, icon='warning'):
            return
        started, message = actions.run_in_terminal(title, steps)
        self.status.set('Started in a Terminal window. When it finishes, press Run check to confirm.'
                        if started else message)

    def open_file(self, kind):
        path = self.paths.get(kind)
        opened = open_in_editor(path) if kind == 'sh' else open_path(path)
        if not opened:
            self.status.set('No %s to open yet: run a check first.' % ('fix script' if kind == 'sh' else 'report')
                            if not path else 'That file is gone (moved or deleted): %s' % path)

    def open_action(self, action):
        label = action['open'][0]
        started, message = actions.open_target(action['open'])
        if started:
            message = 'Opened %s.' % label[len('Open '):] if label.startswith('Open ') else '%s: done.' % label
        self.status.set(message)

    def _selected_plan(self):
        sel = self.plan_tree.selection()
        return self.plan_rows.get(sel[0]) if sel else None

    def run_plan(self):
        p = self._selected_plan()
        if p:
            self.run_action('Update %s' % p['product'], actions.plan_action(p))

    def open_plan(self):
        p = self._selected_plan()
        if p and actions.plan_action(p)['open']:
            self.open_action(actions.plan_action(p))

    def run_all(self):
        action = actions.run_all_action(getattr(self, 'plan', []))
        if action['run']:
            self.run_action('Update %d programs' % len(action['run']), action)

    def _selected_finding(self):
        sel = self.find_tree.selection()
        if not sel or sel[0] not in self.find_rows:
            return None, None
        return self.find_rows[sel[0]][0], self.find_actions[sel[0]]

    def run_finding(self):
        title, action = self._selected_finding()
        if action and action['run']:
            self.run_action(title, action)

    def open_finding(self):
        _title, action = self._selected_finding()
        if action and action['open']:
            self.open_action(action)

    def copy_plan_command(self, _event=None):
        p = self._selected_plan()
        if p and p.get('command'):
            self.copy(p['command'], p['product'], self.copy_one_button)

    def copy_all(self, button=None):
        if self.all_command:
            self.copy(self.all_command, 'all Homebrew updates', button or self.copy_all_button)

    def copy(self, text, what, button=None):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.status.set('Copied the command for %s. Paste it into Terminal.' % what)
        if button is not None:
            label = button.cget('text')
            button.configure(text='Copied')
            self.root.after(1500, lambda: button.configure(text=label))

    def _wheel(self, event):
        # Tk on macOS reports small wheel deltas (1 to 10 per step), not multiples of 120.
        step = -event.delta if abs(event.delta) < 120 else int(-event.delta / 120)
        self.cmd_canvas.yview_scroll(step, 'units')

    def _fill_commands(self, groups):
        for child in self.cmd_list.winfo_children():
            child.destroy()
        self.cmd_list.columnconfigure(1, weight=1)
        row = 0
        for _title, entries in groups:
            for p in entries:
                if not p.get('command') or p.get('confidence') == 'name':
                    continue
                name = tk.Label(self.cmd_list, text=p['product'], anchor='w', background='#ffffff',
                                foreground=INK, font=FONT, width=14)
                name.grid(row=row, column=0, sticky='w', padx=(8, 6), pady=3)
                var = tk.StringVar(value=p['command'])
                entry = ttk.Entry(self.cmd_list, textvariable=var, state='readonly', font=(MONO_FONT, 12))
                entry.grid(row=row, column=1, sticky='ew', pady=3)
                entry.var = var  # the entry goes blank if its variable is garbage collected
                button = ttk.Button(self.cmd_list, text='Copy', width=8)
                button.configure(command=lambda c=p['command'], n=p['product'], b=button: self.copy(c, n, b))
                button.grid(row=row, column=2, padx=(8, 0), pady=3)
                action = actions.plan_action(p)
                if action['run']:
                    run = ttk.Button(self.cmd_list, text='Run', width=8,
                                     command=lambda a=action, n=p['product']: self.run_action('Update %s' % n, a))
                else:  # macOS, Safari and App Store apps: the "command" only opens an updater
                    run = ttk.Button(self.cmd_list, text='Open', width=8,
                                     command=lambda a=action: self.open_action(a))
                    run.configure(state='normal' if action['open'] else 'disabled')
                run.grid(row=row, column=3, padx=8, pady=3)
                for w in (name, entry, button, run):
                    w.bind('<MouseWheel>', self._wheel)
                row += 1
        if not row:
            tk.Label(self.cmd_list, text='No commands: every update here is done by hand.', background='#ffffff',
                     foreground='#5d6878', font=FONT).grid(row=0, column=0, sticky='w', padx=8, pady=6)
        self.cmd_canvas.yview_moveto(0)

    def finding_selected(self, _event=None):
        sel = self.find_tree.selection()
        row = self.find_rows.get(sel[0]) if sel else None
        if row:
            finding, detail, how = row
            self._set_text(self.find_detail, [(finding + '\n', 'head'), ((detail + '\n\n') if detail else '\n', None),
                                              (how, None)])
            self._show_action(self.find_actions[sel[0]], self.run_find_button, self.open_find_button, 'Run fix')
            self.explain_find_button.configure(state='normal')

    def explain_plan(self):
        p = self._selected_plan()
        if p:
            vuln = (self.result or {}).get('vulnerabilities') or {}
            findings = (vuln.get('findings') or []) + (vuln.get('name_matches') or [])
            self.ai.explain(p['product'], ai.explain_plan_prompt(p, findings))

    def explain_finding(self):
        sel = self.find_tree.selection()
        row = self.find_rows.get(sel[0]) if sel else None
        if row:
            self.ai.explain(row[0], ai.explain_finding_prompt(*row))

    # ---------------------------------------------------------------- window --
    def on_close(self):
        if self.running and not messagebox.askokcancel(
                'MacVulCheck', 'A check is still running. Close anyway? A ClamAV scan already '
                               'started keeps running in the background.'):
            return
        self.ai.save_settings()
        save_choices(DATA, self.choices())
        self.root.destroy()


def main():
    if not macutil.is_mac():
        print('The MacVulCheck window runs on macOS. Use "python3 macvulnscan.py --demo" elsewhere.')
        return 1
    root = tk.Tk()
    App(root)
    root.mainloop()
    return 0
