# PyInstaller build for the desktop window: MacVulCheck.app.
#   scripts/build_app.sh                               (release: universal2)
#   python3 -m PyInstaller --noconfirm MacVulCheck.spec  (this Mac's architecture)
# Output: dist/MacVulCheck.app. Data and reports live in
# ~/Library/Application Support/MacVulCheck.

import os

from mvs import __version__

a = Analysis(
    ['MacVulCheck.pyw'],
    pathex=['.'],
    datas=[('mvs/demo_cves.json', 'mvs'), ('data/iocs.json', 'data')],
    # Imported inside functions: the command-line module by gui.py, and the
    # anthropic package by ai.py only when the Claude choice is used.
    hiddenimports=['macvulnscan', 'anthropic'],
    # Optional imports of pydantic and anthropic that a run never loads; left
    # in, they would triple the app's size.
    excludes=['unittest', 'pydoc', 'test', 'numpy', 'mypy', 'pygments', 'rich', 'click', 'PIL',
              'setuptools', 'pkg_resources', 'IPython', 'pytest', 'hypothesis'],
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='MacVulCheck',
    console=False,
    upx=False,
    target_arch=os.environ.get('MVS_TARGET_ARCH'),
)
coll = COLLECT(exe, a.binaries, a.datas, name='MacVulCheck', upx=False)
app = BUNDLE(
    coll,
    name='MacVulCheck.app',
    bundle_identifier='io.github.aes256afro.macvulcheck',
    version=__version__,
    info_plist={
        'CFBundleShortVersionString': __version__,
        'LSMinimumSystemVersion': '11.0',
        'NSHighResolutionCapable': True,
        # The window's colours are drawn for a light background.
        'NSRequiresAquaSystemAppearance': True,
    },
)
