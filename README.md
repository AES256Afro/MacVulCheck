# MacVulCheck

Checks one Mac for known vulnerabilities, malware detections, signs of malware and weak settings, and writes a report that says what to do about each. It is the macOS counterpart of [WinVulCheck](https://github.com/AES256Afro/WinVulCheck) and shares its CVE engine, report format and window layout.

Python 3.8 or newer (tested on 3.9 to 3.15; 3.8 is checked for syntax and library calls only), standard library only. Nothing to install. (The optional Claude choice in the window's AI help tab needs `pip3 install anthropic` when run from source; the app includes it.) macOS 11 or newer.

## Screenshots

From `--demo` (a sample Mac on macOS 14.2.1, not the machine that took them). `python3 scripts/screenshots.py` regenerates them.

The window after a run, and the fix plan with one program selected:

![Window, Summary tab](docs/screenshots/window-summary.png)

![Window, Fix plan tab](docs/screenshots/window-fix-plan.png)

The HTML report: summary, fix plan, and the start of the fix matrix:

![Report summary](docs/screenshots/report-summary.png)

![Report fix plan](docs/screenshots/report-fix-plan.png)

![Report fix matrix](docs/screenshots/report-matrix.png)

## Run it

```bash
python3 macvulnscan.py
```

The first run downloads the NVD CVE feeds (about 250 MB) and builds `data/cvedb.sqlite` (about 245 MB); that takes two or three minutes. Later runs fetch only the small "modified" feed, at most every 6 hours, and finish in about 10 seconds.

With python.org's Python, the first download fails with `CERTIFICATE_VERIFY_FAILED` unless its "Install Certificates.command" has been run. MacVulCheck falls back to the system's `/etc/ssl/cert.pem` in that case, so no action is needed.

Other ways to run it:

| Command | What it does |
|---|---|
| `python3 macvulnscan.py --demo` | Sample run on a bundled outdated Mac (macOS 14.2.1) and 538 real CVE records. No network, any OS. |
| `python3 macvulnscan.py --scan quick` | Also scans Downloads, Desktop, the launch agent folders, /Users/Shared and /tmp with ClamAV. `full` scans the home folder and /Applications; `custom --scan-path FOLDER` scans one folder. Needs `brew install clamav` and one `freshclam`. |
| `python3 macvulnscan.py --no-network` | Uses the CVE data already on disk and does not ask Software Update for pending updates. |
| `python3 macvulnscan.py --open` | Opens the HTML report when done. |
| `python3 macvulnscan.py --snapshot-out mac.json` | Saves the software inventory; `--inventory mac.json` checks it later or on another machine. |
| `python3 macvulnscan.py --skip malware` | Leaves a part out (`vulnerabilities`, `virus`, `malware`, `hardening`). |
| `python3 macvulnscan.py --vt-key KEY` | Looks up the SHA-256 of flagged files on VirusTotal (or set `VT_API_KEY`). Only hashes are sent. |
| `python3 macvulnscan.py --packages` | Also looks up the Python packages (python.org, Homebrew and `pip install --user` site-packages) and global npm packages on [osv.dev](https://osv.dev), which holds the PyPI and npm advisories NVD does not map to products. Sends each package's name and version there; off by default, and the window's "Python/Node packages (osv.dev)" box does the same. |
| `python3 macvulnscan.py --schedule-plist job.plist` | Writes a launchd job that runs the check every Monday at 09:00 (with the same `--out`, `--data-dir`, `--skip` and `--packages`), and prints the two commands that turn it on and off. Nothing is installed until you run them. Each run compares itself with the last report, so the HTML report says what is new. |

Everything works as a normal user; no sudo needed. Run with sudo, it refuses to write through a link in the data or reports path that root does not own, or into a file with a second hard link. Give Terminal (or the app) Full Disk Access in System Settings > Privacy & Security if you want the malware scan to read every user folder.

Exit code: 0 nothing urgent, 2 something urgent (a critical or actively exploited CVE, an unresolved detection, or a critical or high malware lead), 1 the run failed or the options were wrong.

## The window

Four ways to open it:

- Homebrew, from the [AES256Afro tap](https://github.com/AES256Afro/homebrew-tap). Homebrew loads casks from other taps only once you trust them, so trust this one cask first:

  ```bash
  brew tap aes256afro/tap
  brew trust --cask aes256afro/tap/macvulcheck
  brew install --cask macvulcheck
  ```

  `brew upgrade --cask macvulcheck` picks up later releases; `brew uninstall --zap --cask macvulcheck` also removes its CVE database and reports.
- `MacVulCheck.app` from the [GitHub release](https://github.com/AES256Afro/MacVulCheck/releases/latest) (`MacVulCheck-<version>-macos-universal.zip`, runs natively on Apple silicon and Intel): unzip it and move it to /Applications. It is signed with a Developer ID and notarised by Apple, so it opens like any downloaded app. No Python needed. Its CVE database and reports live in `~/Library/Application Support/MacVulCheck`.
- `python3 MacVulCheck.pyw` in this folder. Database and reports stay in `data/` and `reports/` here.
- Build the app yourself: `scripts/build_app.sh` makes the universal app in `dist/MacVulCheck.app` and its zip. It needs Python from python.org (universal2) and sets up its own build tools in `build/venv`. For this Mac's architecture only, `pip3 install pyinstaller` and `python3 -m PyInstaller --noconfirm MacVulCheck.spec` is enough. Copy the app to /Applications.

The window needs a Python with Tk 8.6 or newer: python.org's installer has it; Homebrew's needs `brew install python-tk`. Apple's `/usr/bin/python3` ships an old Tk that draws blank windows.

The left side picks what to check: the four parts, whether to run a ClamAV scan (none, quick, full or one folder; greyed out until ClamAV is installed), whether to download CVE updates first, and an optional VirusTotal key. "Run check" scans this Mac; "Try it on sample data" runs the demo into `reports/sample`. These choices, except the VirusTotal key, are kept in `window_settings.json` in the data folder for the next start. When a check ends the status bar says how long it took, and a notification appears if another app is in front.

The right side has five tabs:

- Summary: one card per part, the "do these first" list, and buttons for the HTML report, the fix script (opened in TextEdit, never run), the reports folder, and "Copy updates", which copies every Homebrew update as one command.
- Fix plan: programs grouped by how they update (Homebrew, App Store, Software Update, by hand). Select one for its steps and four buttons: "Copy command", "Run in Terminal", "Open ..." and "Explain (AI)". Below that, a Commands list with Copy and Run per program, and at the bottom one command that runs every Homebrew update, with "Copy all" and "Run all".
- Other findings: detections, malware leads and setting changes, each with why it matters, how to change it, "Run fix", "Open ..." and "Explain (AI)".
- Progress: the same lines the command line prints.
- AI help: optional model help, below.

On start the window shows the last report. It writes the same four files as the command line.

Shortcuts: Command-R runs the check, Command-O opens the HTML report, Command-1 to Command-5 pick a tab. Double-click a Fix plan row, or select it and press Return, to copy its command; do the same on an Other findings row to open its settings pane. The window needs at least 1060 by 760 points.

### The update commands

A program installed with Homebrew gets `brew upgrade <formula>` or `brew upgrade --cask <cask>`. The combined command is one `brew upgrade` for all formulae and one `brew upgrade --cask` for all casks, joined with `;` so a failed cask does not stop the formulae. Apps from the App Store open the App Store's Updates page. macOS and Safari open Software Update (`sudo softwareupdate --install --all --restart` does the same from Terminal). Everything else names the app's own updater or the vendor's site.

An app that updates itself (Chrome, Firefox, Zoom) can be newer than the version Homebrew recorded. If `brew upgrade --cask` says it is already up to date, use the app's own updater.

### Run and Open buttons

Run never starts anything until you have seen it. It shows the exact command(s) and any caution, then writes a `.command` script to the temp folder and opens it in Terminal. The script prints each command before running it, stays open so you can read the result, and deletes itself. Commands that start with `sudo` ask for your password in that window. Press Run check afterwards to confirm the fix.

| Where | Run | Open |
|---|---|---|
| A Homebrew program | its `brew upgrade` | the vendor's site when the steps name one, else the first CVE on nvd.nist.gov |
| An App Store app | none | the App Store's Updates page |
| macOS and Safari | none | Software Update |
| A program matched by name only | none: check the match first | the first CVE on nvd.nist.gov |
| Run all | every Homebrew update, in one Terminal window | |
| A setting | its Terminal command(s) | the System Settings pane where it is changed by hand |
| A detection | none | Finder with the file selected, or Privacy & Security |
| A malware lead | none: deciding needs a person | Finder with the file selected (nothing is opened or run), or Login Items |

### AI help (optional)

Every check above runs without a model. The AI help tab adds two jobs a model can help with, and checks what it says before using it.

**Mapping a program the product map does not know.** The tab lists the installed programs that are outside the product map (orange ones already match CVE records by name only). Select one and press "Suggest mapping":

1. The window searches the local CVE database for product names that share a word with the program.
2. The model gets only those names and picks the ones that are this exact program.
3. A name the model was not offered is dropped.
4. Nothing is saved until you press "Save mapping".

Saved mappings go to `data/user_products.json`, and every later check uses them, from the window and from the command line. When the built-in map and a saved mapping both match a program, the built-in one wins. Update commands are never taken from the model: a Homebrew command comes from what `brew` reports as installed.

**Explain.** "Explain (AI)" on the Fix plan and Other findings tabs sends the facts of the selected row and asks for a plain-language explanation.

Providers:

| Choice | Talks to | Key |
|---|---|---|
| Local model | LM Studio (`http://127.0.0.1:1234`) or Ollama (`http://127.0.0.1:11434`). "Find local servers" looks for both. | none |
| OpenAI-style API | Any server with OpenAI's `/v1/chat/completions`: OpenAI, OpenRouter, Groq, a model server on your network. | required |
| Claude API | Anthropic's API through the `anthropic` package. Default model `claude-opus-5-5`; "Load models" lists the rest. | pasted in the tab, or `ANTHROPIC_API_KEY`, or a profile from `ant auth login` |

What leaves the Mac:

- With a local model, nothing.
- With a hosted API, only the program's name, version and publisher and the candidate CVE names (mapping), or the row's facts (Explain). For an Other findings row those facts include its detail: a path, a command line, up to 300 characters of a flagged shell profile or cron line, or a short list of hosts file entries, SSH key comments or proxy addresses. Before sending, your home folder path becomes `~`, other accounts' folders become `/Users/someone`, the Mac's name becomes "this Mac", and common password and key forms (Authorization and Cookie headers, `password=`, `--token`, `user:pass@` in URLs, `curl -u`, `mysql -p`, keys such as `sk-`, `ghp_`, `AKIA`, private key blocks) become `[removed]`. A secret in another form can still get through.
- The inventory, the reports and whole files are never sent.

A pasted key is stored only when "Remember" is ticked. It goes in your login keychain (service "MacVulCheck", one item per provider); `data/ai_settings.json` holds only a reference to it. The key is handed to `security` on stdin, so it never shows in `ps`, and it is kept with the address it was saved for: change the address and the saved key is dropped, so paste the key for the new one. A key is sent only over `https://`, or over `http://` to a server on this Mac.

## What you get

Each run writes four files to `reports/`:

- `report-<time>.html`: the report. Summary, "do these first" list, fix plan, fix matrix, virus scan, malware scan, suggested system changes, coverage, limits.
- `report-<time>.json`: the same data for scripts.
- `report-<time>.csv`: the fix matrix as a spreadsheet.
- `fix-plan-<time>.sh`: a bash script. Part 1 runs `brew upgrade` for every vulnerable program Homebrew manages and opens the App Store or Software Update where those do the update. Part 2 lists the setting changes, all commented out, to enable one at a time.

When the folder already holds a report of the same Mac and the same kind of run, the new one says what changed since then: "Since the check of 2026-12-01 09:30: 3 new open CVEs, 5 closed." The line is in the terminal output, the top of the HTML report, the window's Summary tab and the JSON (`meta.since_last`, with up to 20 of the new CVE ids).

## The five parts

**CVE collection** (`mvs/cve_fetcher.py`). Downloads the NVD JSON 2.0 yearly feeds and the "modified" feed, verifies each against its published SHA-256, and keeps the records that can apply to macOS software in SQLite, indexed by product. No API key and no rate limit, because it never calls the NVD search API. A failed or altered download is rolled back.

**Matching** (`mvs/matcher.py`). The inventory (`mvs/inventory.py`) comes from `system_profiler SPApplicationsDataType` (apps, their signer, and whether they came from the App Store), `brew info --installed` (formulae and casks), installer receipts in /var/db/receipts (Node.js, Java and other runtimes), python.org's Python framework, and `sw_vers`. Each version is compared with the CVE ranges.
- 188 common products are in a product map that knows how NVD and the vendor name them, and whether the entry is an app or a Homebrew formula (the `git` formula and an app called Git are different programs).
- Records reviewed by NVD are evaluated the way NVD defines them, including "application X running on macOS". Records for the Windows, Linux, Android or iOS edition of a program do not match.
- Records NVD has not reviewed yet are evaluated on the vendor's own ranges, keeping only those whose platform list includes macOS or names no platform.
- macOS itself is matched by version against Apple's records. A record that names macOS with no version counts as fixed once a macOS update was installed after its publication date (from /Library/Receipts/InstallHistory.plist).
- Programs outside the product map are matched by name and publisher. Those results are listed apart as "possible matches" and are not counted, because a name can collide.

**Fix matrix** (`mvs/fix_matrix.py`). One row per CVE with severity, CVSS, the vulnerable range, the fixed version and the action. Exploited CVEs (CISA KEV) come first. The fix plan groups the same data per product, since one update usually closes many CVEs.

**Virus scan** (`mvs/virus_scan.py`). macOS has its own malware protection, and its signatures are better than anything a script could ship, so this part reports on it: XProtect's definition version and age, its launch and background scan settings, Gatekeeper, and the last 30 days of XProtect Remediator results from the unified log. Any result other than "nothing found" or "removed" is flagged. It also lists other security products it finds, reads Microsoft Defender's state and threat list through `mdatp` when that is installed, and runs ClamAV on demand.

**Malware scan** (`mvs/malware_scan.py`). Looks for traces instead of signatures:
- processes running from temp folders or posing as Apple's, and their code signatures (`codesign`);
- launch agents and daemons, login hooks, cron, periodic scripts, emond rules, StartupItems and shell start-up files, with commands that download and run code, decode hidden payloads, open reverse shells, ask for passwords through AppleScript, read the keychain, strip the quarantine flag or start programs from temp folders;
- authorization plugins and third-party kernel extensions;
- configuration profiles, certificates trusted by hand, the hosts file, system proxies and SSH keys;
- ransom notes and mass-renamed documents;
- disguised files and Mach-O programs posing as documents in Downloads, Desktop, /Users/Shared and the temp folders.

Put known-bad SHA-256 hashes in `data/iocs.json` to have them looked for.

**Suggested system changes** (`mvs/hardening.py`). 28 checks, each with the reason, the clicks in System Settings and the Terminal command:
- protection: SIP, Gatekeeper, XProtect age and background scans, firewall and stealth mode;
- updates: whether this macOS release still gets security updates, pending updates, automatic security responses, automatic checks and installs;
- access: screen lock, automatic login, guest account, root account, password hints, login window user list, daily account with admin rights;
- sharing: Remote Login, Screen Sharing, Remote Management, File Sharing, Remote Apple Events, FTP, Internet Sharing;
- data: FileVault, Time Machine, Find My and Activation Lock.

Apple patches the current macOS and the two releases before it. A Mac on an older release fails "macOS release still gets security updates" however recent its last update is.

## Limits

- Apps in /Applications and ~/Applications, Homebrew formulae and casks, and a few runtimes from .pkg installers are checked. pip and npm packages installed for the whole Mac are looked up on osv.dev only with `--packages`; project folders and virtual environments are not read. Browser extensions, plug-ins, firmware and programs copied elsewhere by hand are not checked.
- Microsoft Office, Steam and a few others have no version ranges that can be compared. The report lists them as not comparable.
- A macOS CVE with no fixed version on record counts as fixed once an update was installed after its publication date.
- "All versions" records with no fixed version that are older than a year are left out; they nearly always lack data.
- The malware scan is heuristic. It can miss hidden malware and it flags developer tools that are signed ad hoc or run from temp folders. Its command checks match patterns in the text of start-up files, cron jobs and running commands; a shell can spell the same command in more ways than any list of patterns covers.
- Without Full Disk Access some folders are skipped, and the scan says which.

## Tests

```bash
python3 -m unittest discover -s tests
```

165 tests, no network or particular Mac state needed. The model client tests talk to a fake server on 127.0.0.1. The window tests are skipped on a Python without tkinter, and the test that opens the window on the demo data is skipped where no window server is reachable (SSH, a sandbox).

## Layout

```
macvulnscan.py        command line
MacVulCheck.pyw       desktop window (mvs/gui.py, tkinter)
MacVulCheck.spec      PyInstaller build of the window as MacVulCheck.app
mvs/macutil.py        macOS commands, property lists, app paths, link-safe file writes
mvs/netutil.py        HTTP with size limits and https-only redirects
mvs/inventory.py      macOS version, apps, Homebrew, receipts, update history
mvs/cve_fetcher.py    NVD feeds, SQLite store
mvs/matcher.py        product map and matching rules
mvs/versioncmp.py     version comparison, CPE parsing
mvs/fix_matrix.py     fix matrix, fix plan, fix script
mvs/actions.py        what the window's Run and Open buttons do
mvs/virus_scan.py     XProtect, Gatekeeper, Remediator history, Defender, ClamAV
mvs/malware_scan.py   heuristic malware checks
mvs/hardening.py      setting checks
mvs/packages.py       Python and Node packages, looked up on osv.dev
mvs/report.py         HTML, JSON, CSV
mvs/gui.py            desktop window
mvs/gui_ai.py         the window's AI help tab and Explain pop-up
mvs/ai.py             model clients, mapping suggestions, keychain storage
mvs/demo_cves.json    sample CVE records for --demo
data/iocs.json        your own known-bad hashes
tests/test_mvs.py     tests
tests/test_window.py  opens the window on the demo data
scripts/build_app.sh    universal2 release build and zip
scripts/screenshots.py  regenerates docs/screenshots from the demo run
```

## License

MIT. See [LICENSE](LICENSE).
