"""Opens the real window on the demo data and checks the results show.

Skipped where no window server is reachable (an SSH session, a sandbox).
"""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import macvulnscan  # noqa: E402

try:
    import tkinter as tk
    from mvs import gui
except ImportError:  # a Python built without Tk
    tk = gui = None


class Window(unittest.TestCase):
    def setUp(self):
        if tk is None:
            self.skipTest('no Tk in this Python')
        try:
            self.root = tk.Tk()
        except tk.TclError as e:
            self.skipTest('no window server: %s' % e)
        self.root.withdraw()
        self.addCleanup(self.root.destroy)

    def test_demo_result_fills_the_window(self):
        # The window reads its settings and the newest report from the checkout's own
        # data and reports folders; an empty folder keeps this Mac's files out of it.
        folder = tempfile.mkdtemp(dir=os.environ.get('TMPDIR'))
        self.addCleanup(shutil.rmtree, folder)
        for name in ('DATA', 'REPORTS'):
            patcher = mock.patch.object(gui, name, folder)
            patcher.start()
            self.addCleanup(patcher.stop)
        app = gui.App(self.root)
        app.active = True
        with tempfile.TemporaryDirectory() as out:
            outcome = macvulnscan.execute(macvulnscan.parse_args(['--demo', '--out', out]))
            app.started = 0
            with mock.patch.object(gui, 'notify') as notify, \
                    mock.patch.object(gui.messagebox, 'showerror') as error:
                app.finish('done', outcome)
            error.assert_not_called()
            notify.assert_not_called()
            self.root.update_idletasks()
            self.assertTrue(app.plan_tree.get_children())
            # The demo checks software only; the other parts would read this Mac.
            self.assertFalse(app.find_tree.get_children())
            self.assertIn('were not checked', app.find_detail.get('1.0', 'end'))
            self.assertEqual(app.tabs.index(app.tabs.select()), 0)
            self.assertIn('Reports saved in', app.status.get())
            # Every group row carries one of the short titles.
            groups = [app.plan_tree.item(i, 'values')[0] for i in app.plan_tree.get_children()
                      if 'group' in app.plan_tree.item(i, 'tags')]
            self.assertTrue(groups)
            self.assertTrue(all(any(g.startswith(s) for s in gui.SHORT_GROUPS.values()) for g in groups))
            # The demo plans real Homebrew names; its Run buttons must not update this Mac.
            self.assertIn('sample data', app.run_refusal)
            # Commands from a report read back from disk are not run; a live result shows them in full.
            long_step = {'run': [('a', 'brew upgrade a'), ('b', 'sudo defaults write x ' + 'y' * 80 + '; curl z')],
                         'admin': True, 'caution': ''}
            with mock.patch.object(gui.messagebox, 'showinfo') as info, \
                    mock.patch.object(gui.messagebox, 'askokcancel', return_value=False) as ask, \
                    mock.patch.object(gui.actions, 'run_in_terminal') as run:
                app.run_refusal = 'read back from disk'
                app.run_action('x', long_step)
                info.assert_called_once()
                ask.assert_not_called()
                app.run_refusal = ''
                app.run_action('x', long_step)
                self.assertIn('; curl z', ask.call_args[0][1])
                run.assert_not_called()
            # Return does what a double-click does, for keyboard use.
            for tree in (app.plan_tree, app.find_tree):
                self.assertTrue(tree.bind('<Return>'))
            # A row picked before the next result must not overwrite that result's text.
            row = next(i for i in app.plan_tree.get_children() if i in app.plan_rows)
            app.plan_tree.selection_set(row)
            self.root.update()
            outcome['result']['vulnerabilities'] = None
            with mock.patch.object(gui, 'notify'):
                app.finish('done', outcome)
            self.root.update()
            self.assertIn('not checked', app.plan_detail.get('1.0', 'end'))


if __name__ == '__main__':
    unittest.main()
