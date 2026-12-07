#!/bin/bash
# Build dist/MacVulCheck.app for Apple Silicon and Intel (universal2) and zip it.
#
#     scripts/build_app.sh
#
# Needs the python.org Python 3 installer's build, which is universal2, and
# network access for pip. Build tools go in build/venv; the system and user
# site-packages are not touched. Output: dist/MacVulCheck.app and
# dist/MacVulCheck-<version>-macos-universal.zip.
#
# Signing and notarisation (both optional; without them the app is ad-hoc
# signed and Gatekeeper asks for right-click > Open):
#   MVS_SIGN_IDENTITY   a "Developer ID Application" identity (name or SHA-1)
#   MVS_NOTARY_PROFILE  a notarytool keychain profile, made once with
#                       xcrun notarytool store-credentials <profile> --apple-id <id> --team-id <team>
set -euo pipefail
cd "$(dirname "$0")/.."

PY=${PYTHON:-/Library/Frameworks/Python.framework/Versions/Current/bin/python3}
if [ "$(lipo -archs "$PY" 2>/dev/null)" != "x86_64 arm64" ]; then
    echo "$PY is not a universal2 Python. Install Python 3 from python.org or set PYTHON." >&2
    exit 1
fi

VENV=build/venv
[ -x "$VENV/bin/python" ] || "$PY" -m venv "$VENV"
"$VENV/bin/python" -m pip install -q --upgrade pip pyinstaller anthropic

# pip installs each compiled package for the running architecture only, and
# PyInstaller refuses a universal2 build with any single-architecture binary.
# Fetch the same version's wheel for the other architecture and fuse the two.
"$VENV/bin/python" - <<'EOF'
import glob, importlib.metadata, os, platform, subprocess, sys, tempfile, zipfile

other = 'x86_64' if platform.machine() == 'arm64' else 'arm64'
pyver = '%d.%d' % sys.version_info[:2]
abi = 'cp%d%d' % sys.version_info[:2]


def archs(path):
    out = subprocess.run(['lipo', '-archs', path], capture_output=True, text=True)
    return out.stdout.split() if out.returncode == 0 else None


for dist in importlib.metadata.distributions():
    thin = [f for f in dist.files or () if f.suffix in ('.so', '.dylib')
            and len(archs(str(f.locate())) or ()) == 1]
    if not thin:
        continue
    name, version = dist.metadata['Name'], dist.version
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([sys.executable, '-m', 'pip', 'download', '-q', '--no-deps', '--only-binary=:all:',
                        '--platform', 'macosx_11_0_' + other, '--python-version', pyver,
                        '--implementation', 'cp', '--abi', abi, '--abi', 'abi3', '--abi', 'none',
                        '-d', tmp, '%s==%s' % (name, version)], check=True)
        wheel = glob.glob(os.path.join(tmp, '*.whl'))[0]
        with zipfile.ZipFile(wheel) as z:
            for f in thin:
                here = str(f.locate())
                there = z.extract(str(f).replace(os.sep, '/'), tmp)
                fused = here + '.fused'
                subprocess.run(['lipo', '-create', here, there, '-output', fused], check=True)
                os.replace(fused, here)
                print('fused %s %s: %s' % (name, version, f))
EOF

rm -rf build/MacVulCheck dist/MacVulCheck dist/MacVulCheck.app
MVS_TARGET_ARCH=universal2 "$VENV/bin/python" -m PyInstaller --noconfirm --log-level WARN MacVulCheck.spec

thin=$(find dist/MacVulCheck.app -type f | while read -r f; do
    a=$(lipo -archs "$f" 2>/dev/null) || continue
    [ "$a" = "x86_64 arm64" ] || echo "$a  $f"
done)
if [ -n "$thin" ]; then
    echo "Single-architecture binaries left in the app:" >&2
    echo "$thin" >&2
    exit 1
fi

if [ -n "${MVS_SIGN_IDENTITY:-}" ]; then
    # Notarisation requires every binary signed with the Developer ID, a secure
    # timestamp and the hardened runtime; inner binaries first, bundle last.
    find dist/MacVulCheck.app/Contents -type f ! -path '*/Contents/MacOS/MacVulCheck' | while read -r f; do
        lipo -archs "$f" >/dev/null 2>&1 || continue
        codesign --force --timestamp --options runtime --sign "$MVS_SIGN_IDENTITY" "$f"
    done
    codesign --force --timestamp --options runtime --entitlements entitlements.plist \
        --sign "$MVS_SIGN_IDENTITY" dist/MacVulCheck.app
    codesign --verify --strict --deep dist/MacVulCheck.app
fi

version=$("$VENV/bin/python" -c 'from mvs import __version__; print(__version__)')
zip=dist/MacVulCheck-$version-macos-universal.zip
rm -f "$zip"
ditto -c -k --sequesterRsrc --keepParent dist/MacVulCheck.app "$zip"

if [ -n "${MVS_NOTARY_PROFILE:-}" ]; then
    [ -n "${MVS_SIGN_IDENTITY:-}" ] || { echo "MVS_NOTARY_PROFILE needs MVS_SIGN_IDENTITY" >&2; exit 1; }
    xcrun notarytool submit "$zip" --keychain-profile "$MVS_NOTARY_PROFILE" --wait
    xcrun stapler staple dist/MacVulCheck.app
    spctl --assess --type execute --verbose dist/MacVulCheck.app
    # Re-zip so the download carries the stapled ticket and opens offline.
    rm -f "$zip"
    ditto -c -k --sequesterRsrc --keepParent dist/MacVulCheck.app "$zip"
fi
echo "$zip"
