# Audit Log

Current stage: 1
Current category / sweep: design #3

Verification for every batch: `python3 -m unittest discover -s tests`, `pyflakes macvulnscan.py mvs tests scripts`, and `python3 macvulnscan.py --demo` (the project has no separate build step for source runs; `scripts/build_app.sh` makes the release app).

## Stage checklist
- [ ] Stage 1: design and usability
- [ ] Stage 2: code, bug and security audit
- [ ] Stage 3: polish sweeps
- [ ] Stage 4: midpoint review
- [ ] Stage 5: re-audit
- [ ] Stage 6: close the gaps
- [ ] Stage 7: final mural

## Sweep history
| Stage | Category | Sweep # | Issues found | Fixed | Blocked | Clean? |
|---|---|---|---|---|---|---|
| 1 | design | 1 | 3 | 3 | 0 | no |
| 1 | quality of life | 1 | 3 | 3 | 0 | no |
| 1 | function | 1 | 5 | 5 | 0 | no |
| 1 | usability | 1 | 2 | 2 | 0 | no |
| 1 | design | 2 | 5 | 5 | 0 | no |
| 1 | quality of life | 2 | 1 | 1 | 0 | no |
| 1 | function | 2 | 2 | 2 | 0 | no |
| 1 | usability | 2 | 1 | 1 | 0 | no |

### Stage 1 details

Design #1
- Report had no print styles: the sticky nav, filter box and Copy buttons printed. Added `@media print` and a beforeprint handler that opens every `<details>` block.
- The fix matrix filter input and severity select had no accessible label. Added `aria-label`.
- The Explain pop-up's text box had no set colours while every other text box in the window sets them for dark mode. Set white background and the window's ink colour; `gui_ai` now uses a named `INK` constant instead of a literal.

Quality of life #1
- No keyboard shortcuts. Added Command-R (run check), Command-O (open report), Command-1 to 5 (tabs); the Run button shows the shortcut.
- Setting commands in the HTML report were bare `<pre>` blocks while the fix plan had Copy buttons. They now use the same copy widget.
- Double-clicking a row on Other findings did nothing (the Fix plan copies on double-click). It now does what Open does.

Function #1
- The ransomware check referenced an undefined name (`blocked`), raised NameError on every run, and so never reported ransom notes or mass-renamed files; the run only showed "Check ransomware traces failed". Fixed, with two tests (`test_ransomware_traces`, `test_clean_home_has_no_leads`).
- The hot-file check collected folders blocked by privacy controls but never reported them, though the README says the scan names them. Both file checks now share one list, reported once as a note.
- "Copy all updates" on the Summary tab showed "Copied" on the hidden Fix plan button. It now changes its own label.
- Matrix rows with no severity had `data-sev=""`, so the "Unknown" filter hid them. They now carry `Unknown`.
- Command-R during a run could still pop up dialogs. `run_check` returns while a check runs.

Usability #1
- Tab names gave no hint of how much was found. Fix plan and Other findings now show their counts.
- With no CVE database and "Download updates first" off, a check ran and silently skipped CVEs. The window now asks first.

Design #2 (checked on screen with the demo run, window captured by `scripts/screenshots.py` into a scratch folder)
- The Fix plan table's six fixed columns were wider than the tab, so "Exploited" was off screen. Narrowed them to fit a 960-wide window.
- The step box under the Fix plan cut its text off with no way to scroll. Added a scrollbar and one more line.
- The "Update everything Homebrew can" box was clipped at the bottom of the tab because it was packed after the expanding Commands list. It is now packed from the bottom so the list shrinks instead; the command box is two lines.
- The Summary heading ("sample Mac, macOS ... Demo run on sample data ...") ran off the right edge. It now wraps.
- The HTML report did not say which MacVulCheck version wrote it. The header line now does.

Quality of life #2
- The window forgot the chosen parts, scan type, scan folder and download setting at every launch. They are saved to `data/window_settings.json` (gitignored) on Run and on close; the VirusTotal key is not stored. Test: `test_choices_round_trip`.

Function #2
- With the CVE part switched off, the Fix plan said "No known vulnerabilities in the installed versions." It now says the part was not checked.
- "Do these first" (window and report) gave `open "x-apple.systempreferences:..."` as the how-to for macOS and Safari. Entries that are not Homebrew now show their first step in words.

Usability #2
- The settings table in the report headed its severity column "Weight". Renamed to "Severity".

## Plan and milestones

## Close the Gaps

## Held for approval

## Blocked (with reason)
