#!/usr/bin/env python3
"""Regenerate the README screenshots in docs/screenshots from the demo run.

    python3 scripts/screenshots.py

Needs macOS, a Python with Tk, Google Chrome (headless, for the report) and
Screen Recording permission for the app that runs it (for screencapture).
Only demo data is shown: the window's host name, scan folder and CVE database
line are replaced before anything is captured, so no detail of the Mac running
it gets in.
"""
import ctypes
import ctypes.util
import io
import os
import platform
import subprocess
import sys
import tempfile
import time
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
OUT = os.path.join(HERE, 'docs', 'screenshots')
CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'


def demo_run(folder):
    import macvulnscan
    with redirect_stdout(io.StringIO()):
        return macvulnscan.execute(macvulnscan.parse_args(['--demo', '--out', folder]))


def own_window_id():
    """CGWindowID of this process's window, from the window server.

    Capturing by id (screencapture -l) takes only this window's pixels, so a
    notification or dialog drawn over it cannot end up in the picture.
    """
    cg = ctypes.CDLL(ctypes.util.find_library('CoreGraphics'))
    cf = ctypes.CDLL(ctypes.util.find_library('CoreFoundation'))
    vp, ci = ctypes.c_void_p, ctypes.c_long
    cg.CGWindowListCopyWindowInfo.restype = vp
    cg.CGWindowListCopyWindowInfo.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
    cf.CFArrayGetCount.restype, cf.CFArrayGetCount.argtypes = ci, [vp]
    cf.CFArrayGetValueAtIndex.restype, cf.CFArrayGetValueAtIndex.argtypes = vp, [vp, ci]
    cf.CFDictionaryGetValue.restype, cf.CFDictionaryGetValue.argtypes = vp, [vp, vp]
    cf.CFStringCreateWithCString.restype = vp
    cf.CFStringCreateWithCString.argtypes = [vp, ctypes.c_char_p, ctypes.c_uint32]
    cf.CFNumberGetValue.argtypes = [vp, ctypes.c_int, vp]

    def key(name):
        return cf.CFStringCreateWithCString(None, name, 0x08000100)  # kCFStringEncodingUTF8

    def number(d, name):
        out = ctypes.c_long(0)
        ref = cf.CFDictionaryGetValue(d, key(name))
        if ref:
            cf.CFNumberGetValue(ref, 4, ctypes.byref(out))  # kCFNumberSInt64Type
        return out.value

    windows = cg.CGWindowListCopyWindowInfo(1, 0)  # kCGWindowListOptionOnScreenOnly
    best = None
    for i in range(cf.CFArrayGetCount(windows)):
        d = cf.CFArrayGetValueAtIndex(windows, i)
        if number(d, b'kCGWindowOwnerPID') == os.getpid() and number(d, b'kCGWindowLayer') >= 0:
            best = best or number(d, b'kCGWindowNumber')
    if not best:
        raise SystemExit('could not find the Tk window on screen')
    return best


def capture_window(root, path):
    root.update()
    time.sleep(0.4)
    root.update()
    subprocess.run(['/usr/sbin/screencapture', '-x', '-o', '-l%d' % own_window_id(), path], check=True)


def window_shots(outcome):
    import tkinter as tk
    # The header shows the host name; the demo stands for no particular Mac.
    platform.node = lambda: 'sample-mac'
    from mvs import gui
    # The database line would show this Mac's record count and sync time.
    gui.database_status = lambda: (330000, time.strftime('%Y-%m-%d') + ' 06:00')
    root = tk.Tk()
    app = gui.App(root)
    app.scan_path.set('~/Downloads')
    root.geometry('1180x780+60+60')
    root.lift()
    app.show_result(outcome['result'], outcome['paths'])
    app.status.set('Done. Reports saved in reports/sample')
    app.tabs.select(0)
    capture_window(root, os.path.join(OUT, 'window-summary.png'))
    app.tabs.select(1)
    rows = [k for k in app.plan_tree.get_children() if k in app.plan_rows]
    git = [k for k in rows if app.plan_rows[k]['product'] == 'git']
    app.plan_tree.selection_set((git or rows)[0])
    root.update()
    app.plan_selected()
    capture_window(root, os.path.join(OUT, 'window-fix-plan.png'))
    root.destroy()


HIDE_BEFORE = '''<script>
(function () {
  var el = document.getElementById("%s");
  for (; el && el !== document.body; el = el.parentElement) {
    for (var s = el.previousElementSibling; s; s = s.previousElementSibling) {
      if (s.tagName !== "NAV" && s.tagName !== "SCRIPT" && s.tagName !== "STYLE") s.style.display = "none";
    }
  }
})();
</script>'''


def report_shots(html_path):
    with open(html_path, encoding='utf-8') as f:
        html = f.read()
    for name, anchor, height in (('report-summary', '', 1000), ('report-fix-plan', 'plan', 1000),
                                 ('report-matrix', 'matrix-h', 900)):
        page = html
        if anchor:
            # Headless Chrome screenshots from the top whatever the scroll
            # position, so hide what comes before the section instead.
            page = html.replace('</body>', HIDE_BEFORE % anchor + '</body>')
        with tempfile.NamedTemporaryFile('w', suffix='.html', delete=False, encoding='utf-8') as t:
            t.write(page)
        try:
            subprocess.run([CHROME, '--headless=new', '--disable-gpu', '--hide-scrollbars',
                            '--force-device-scale-factor=1', '--window-size=1200,%d' % height,
                            '--screenshot=%s' % os.path.join(OUT, name + '.png'), 'file://' + t.name],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        finally:
            os.unlink(t.name)


def main():
    os.makedirs(OUT, exist_ok=True)
    with tempfile.TemporaryDirectory() as folder:
        outcome = demo_run(folder)
        report_shots(outcome['paths']['html'])
        window_shots(outcome)
    for name in sorted(os.listdir(OUT)):
        print(os.path.join('docs', 'screenshots', name))


if __name__ == '__main__':
    main()
