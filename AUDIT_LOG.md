# Audit Log

Current stage: 5
Current category / sweep: all stages closed; the three held questions were approved and done (see Approved after the audit)

Verification for every batch: `python3 -m unittest discover -s tests`, `pyflakes macvulnscan.py mvs tests scripts`, and `python3 macvulnscan.py --demo` (the project has no separate build step for source runs; `scripts/build_app.sh` makes the release app).

## Stage checklist
- [x] Stage 1: design and usability (quality of life retired after 9 sweeps; design, function and usability stopped at the 10-sweep limit)
- [x] Stage 2: code, bug and security audit (code quality and security retired after sweep 4; bugs retired after sweep 21; plan M1 to M4 done; M3 after approval)
- [x] Stage 3: polish sweeps (quality of life, optimization and new features retired; readability, usability and visual stopped at the 10-sweep cap)
- [x] Stage 4: midpoint review (what you might be missing, 2 items built, 2 planned; audit-mural-midpoint.html)
- [x] Stage 5: re-audit (bugs, code quality and security stopped at the 10-sweep cap; M5 and M6 done)
- [x] Stage 6: close the gaps (seven gaps, each with what, why and fix)
- [x] Stage 7: final mural (audit-mural-final.html: Done, Changed, Planned, Suggested, Held/Blocked, Stats)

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
| 1 | design | 3 | 3 | 3 | 0 | no |
| 1 | quality of life | 3 | 0 | 0 | 0 | yes |
| 1 | function | 3 | 2 | 2 | 0 | no |
| 1 | usability | 3 | 2 | 2 | 0 | no |
| 1 | design | 4 | 2 | 2 | 0 | no |
| 1 | quality of life | 4 | 0 | 0 | 0 | yes |
| 1 | function | 4 | 0 | 0 | 0 | yes |
| 1 | usability | 4 | 1 | 1 | 0 | no |
| 1 | design | 5 | 3 | 3 | 0 | no |
| 1 | quality of life | 5 | 1 | 1 | 0 | no |
| 1 | function | 5 | 1 | 1 | 0 | no |
| 1 | usability | 5 | 1 | 1 | 0 | no |
| 1 | design | 6 | 3 | 3 | 0 | no |
| 1 | quality of life | 6 | 1 | 1 | 0 | no |
| 1 | function | 6 | 1 | 1 | 0 | no |
| 1 | usability | 6 | 0 | 0 | 0 | yes |
| 1 | design | 7 | 1 | 1 | 0 | no |
| 1 | quality of life | 7 | 0 | 0 | 0 | yes |
| 1 | function | 7 | 1 | 1 | 0 | no |
| 1 | usability | 7 | 0 | 0 | 0 | yes |
| 1 | design | 8 | 3 | 3 | 0 | no |
| 1 | quality of life | 8 | 0 | 0 | 0 | yes |
| 1 | function | 8 | 3 | 3 | 0 | no |
| 1 | usability | 8 | 1 | 1 | 0 | no |
| 1 | design | 9 | 2 | 2 | 0 | no |
| 1 | quality of life | 9 | 0 | 0 | 0 | yes (retired: 3 clean in a row) |
| 1 | function | 9 | 1 | 1 | 0 | no |
| 1 | usability | 9 | 0 | 0 | 0 | yes |
| 1 | design | 10 | 3 | 3 | 0 | no (limit reached) |
| 1 | function | 10 | 0 | 0 | 0 | yes (limit reached) |
| 1 | usability | 10 | 0 | 0 | 0 | yes (limit reached) |
| 2 | code quality | 1 | 4 | 4 | 0 | no |
| 2 | bugs | 1 | 1 | 1 | 0 | no |
| 2 | security | 1 | 4 | 4 | 0 | no |
| 2 | code quality | 2 | 0 | 0 | 0 | yes |
| 2 | bugs | 2 | 3 | 3 | 0 | no |
| 2 | security | 2 | 0 | 0 | 0 | yes |
| 2 | code quality | 3 | 0 | 0 | 0 | yes |
| 2 | bugs | 3 | 1 | 1 | 0 | no |
| 2 | security | 3 | 0 | 0 | 0 | yes |
| 2 | code quality | 4 | 0 | 0 | 0 | yes (retired: 3 clean in a row) |
| 2 | bugs | 4 | 1 | 1 | 0 | no |
| 2 | security | 4 | 0 | 0 | 0 | yes (retired: 3 clean in a row) |
| 2 | bugs | 5 | 1 | 1 | 0 | no |
| 2 | bugs | 6 | 6 | 6 | 0 | no |
| 2 | bugs | 7 | 7 | 7 | 0 | no |
| 2 | bugs | 8 | 6 | 6 | 0 | no |
| 2 | bugs | 9 | 2 | 2 | 0 | no |
| 2 | bugs | 10 | 1 | 1 | 0 | no |
| 2 | bugs | 11 | 7 | 7 | 0 | no |
| 2 | bugs | 12 | 3 | 3 | 0 | no |
| 2 | bugs | 13 | 8 | 8 | 0 | no |
| 2 | bugs | 14 | 2 | 2 | 0 | no |
| 2 | bugs | 15 | 0 | 0 | 0 | yes |
| 2 | bugs | 16 | 4 | 4 | 0 | no |
| 2 | bugs | 17 | 0 | 0 | 0 | yes |
| 2 | bugs | 18 | 5 | 5 | 0 | no |
| 2 | bugs | 19 | 0 | 0 | 0 | yes |
| 2 | bugs | 20 | 0 | 0 | 0 | yes |
| 2 | bugs | 21 | 0 | 0 | 0 | yes (retired: 3 clean in a row) |
| 3 | new features | 1 | 1 | 1 | 0 | no |
| 3 | optimization | 1 | 1 | 1 | 0 | no |
| 3 | visual | 1 | 1 | 1 | 0 | no |
| 3 | usability | 1 | 1 | 1 | 0 | no |
| 3 | quality of life | 1 | 0 | 0 | 0 | yes |
| 3 | readability | 1 | 10 | 10 | 0 | no |
| 3 | new features | 2 | 1 | 1 | 0 | no |
| 3 | readability | 2 | 10 | 10 | 0 | no |
| 3 | optimization | 2 | 2 | 2 | 0 | no |
| 3 | usability | 2 | 1 | 1 | 0 | no |
| 3 | visual | 2 | 0 | 0 | 0 | yes |
| 3 | quality of life | 2 | 0 | 0 | 0 | yes |
| 3 | new features | 3 | 2 | 2 | 0 | no |
| 3 | readability | 3 | 8 | 8 | 0 | no |
| 3 | visual | 3 | 1 | 1 | 0 | no |
| 3 | usability | 3 | 1 | 1 | 0 | no |
| 3 | quality of life | 3 | 0 | 0 | 0 | yes (retired: 3 clean in a row) |
| 3 | optimization | 3 | 1 | 1 | 0 | no |
| 3 | new features | 4 | 1 | 1 | 0 | no |
| 3 | optimization | 4 | 0 | 0 | 0 | yes |
| 3 | visual | 4 | 0 | 0 | 0 | yes |
| 3 | usability | 4 | 0 | 0 | 0 | yes |
| 3 | new features | 5 | 0 | 0 | 0 | yes |
| 3 | usability | 5 | 1 | 1 | 0 | no |
| 3 | visual | 5 | 0 | 0 | 0 | yes |
| 3 | readability | 4 | 10 | 10 | 0 | no |
| 3 | optimization | 5 | 0 | 0 | 0 | yes |
| 3 | usability | 6 | 1 | 1 | 0 | no |
| 3 | visual | 6 | 1 | 1 | 0 | no |
| 3 | new features | 6 | 0 | 0 | 0 | yes |
| 3 | optimization | 6 | 0 | 0 | 0 | yes (retired: 3 clean in a row) |
| 3 | readability | 5 | 12 | 11 | 0 | no |
| 3 | visual | 7 | 1 | 1 | 0 | no |
| 3 | usability | 7 | 0 | 0 | 0 | yes |
| 3 | new features | 7 | 1 | 1 | 0 | no |
| 3 | visual | 8 | 0 | 0 | 0 | yes |
| 3 | usability | 8 | 0 | 0 | 0 | yes |
| 3 | new features | 8 | 0 | 0 | 0 | yes |
| 3 | readability | 6 | 5 | 5 | 0 | no |
| 3 | usability | 9 | 2 | 2 | 0 | no |
| 3 | visual | 9 | 1 | 1 | 0 | no |
| 3 | new features | 9 | 0 | 0 | 0 | yes |
| 3 | usability | 10 | 0 | 0 | 0 | yes (cap of 10 reached; last 2 sweeps 9 and 10: one fix, one clean) |
| 3 | visual | 10 | 0 | 0 | 0 | yes (cap of 10 reached; sweep 9 had one fix) |
| 3 | new features | 10 | 0 | 0 | 0 | yes (retired: 3 clean in a row) |
| 3 | readability | 7 | 3 | 3 | 0 | no |
| 3 | readability | 8 | 1 | 1 | 0 | no |
| 3 | readability | 9 | 1 | 1 | 0 | no |
| 3 | readability | 10 | 1 | 1 | 0 | no (cap of 10 reached) |
| 5 | bugs | 1 | 5 | 5 | 0 | no |
| 5 | security | 1 | 3 | 3 | 0 | no |
| 5 | code quality | 1 | 1 | 1 | 0 | no |
| 5 | bugs | 2 | 7 | 7 | 0 | no |
| 5 | security | 2 | 4 | 4 | 0 | no |
| 5 | code quality | 2 | 8 | 8 | 0 | no |
| 5 | bugs | 3 | 5 | 5 | 0 | no |
| 5 | security | 3 | 5 | 5 | 0 | no |
| 5 | code quality | 3 | 9 | 9 | 0 | no |
| 5 | bugs | 4 | 4 | 4 | 0 | no |
| 5 | security | 4 | 6 | 5 | 0 | no |
| 5 | code quality | 4 | 6 | 6 | 0 | no |
| 5 | bugs | 5 | 4 | 4 | 0 | no |
| 5 | security | 5 | 4 | 4 | 0 | no |
| 5 | code quality | 5 | 6 | 6 | 0 | no |
| 5 | security | 6 | 4 | 4 | 0 | no |
| 5 | bugs | 6 | 4 | 3 | 0 | no (the fourth, a cut gzip answer, was already fixed in code quality #5) |
| 5 | bugs | 7 | 3 | 3 | 0 | no |
| 5 | security | 7 | 4 | 4 | 0 | no |
| 5 | code quality | 6 | 9 | 9 | 0 | no |
| 5 | bugs | 8 | 8 | 8 | 0 | no |
| 5 | code quality | 7 | 11 | 11 | 0 | no |
| 5 | security | 8 | 7 | 7 | 0 | no |
| 5 | bugs | 9 | 6 | 6 | 0 | no |
| 5 | code quality | 8 | 12 | 12 | 0 | no |
| 5 | code quality | 9 | 16 | 16 | 0 | no |
| 5 | bugs | 10 | 6 | 6 | 0 | cap reached |
| 5 | security | 9 | 9 | 8 | 0 | no (one left as is: data folder makedirs before the link check) |
| 5 | code quality | 10 | 19 | 19 | 0 | no, cap reached |
| 5 | security | 10 | 6 | 6 | 0 | no, cap reached (small parts left as is, see notes) |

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

Design #3 (every tab captured with synthetic virus, malware and settings findings, at 1180x780 and at the minimum size)
- Several labels had a fixed `wraplength` (640 or none), so text ran off the tab or was clipped on narrow windows: the AI help intro and privacy lines, the Fix plan and Other findings intros. A `wrapping_label` helper wraps to the label's current width.
- At the minimum height the status bar under the tabs was pushed out of the window. It is packed before the body now.
- On the AI help tab the Suggest/Save buttons were squashed to blank bars and the answer box vanished when the window was short. Buttons and answer box are packed from the bottom first; the program list shrinks instead. Column widths reduced so all four columns show.

Quality of life #3: clean.

Function #3
- The Other findings detail box clipped long text with no scrollbar (the command line was cut to "Terminal: open"). Added a scrollbar.
- For settings whose only command opens a System Settings pane, the detail showed it as a Terminal command although the Open button does the same. Only real shell commands are listed now.

Usability #3
- At the old minimum size (960x620) the Run check button and the sample-data button were below the window edge, and the tab names were cut. The buttons are packed from the bottom of the left column so they always show; the minimum size is 1060x760 (checked on screen).
- The AI provider labels were too long for one row. Shortened to "Local (LM Studio, Ollama)", "OpenAI-style API", "Claude API"; the privacy line below names what each sends.

Design #4 (full report rendered from synthetic virus, malware and settings results, sections captured with headless Chrome)
- XProtect Remediator's last scan printed as `2026-12-07T03:00`. The "T" is now a space, as elsewhere in the report.
- A malware finding with no detail left an empty line under its title. The line break is only written when there is a detail.

Quality of life #4: clean.

Function #4: clean (CLI error paths, Run fix with several commands, Explain while a model request is busy, ClamAV path checks all behave).

Usability #4
- The first run downloads about 250 MB and printed only "feed 2024: downloading 32.0 MB" per feed, then nothing until it finished; the window's status bar sat on that line. Feeds over 5 MB now log 25/50/75/100 %. Test `test_sync_downloads_each_feed_once` drives a whole sync against fake downloads (the sync path had no test) and checks the six-hour skip.

Design #5 (report in light mode with headless Chrome; window at 1060x760)
- Counts read "11 product(s)", "1 detection(s)", "CVE(s)" in the report cards, the window cards, the Homebrew note and the command-line output. A `plural()` helper in `mvs/__init__.py` writes "1 detection", "11 products". Test `test_plural`.
- At the minimum size the first card's title was cut to "Vulnerabilitie". Renamed to "Software", which matches the other one-word titles.
- The Settings card broke "recommended" across two lines at the minimum size. It now reads "to fix / 7 suggested, 8 fine".

Quality of life #5
- A full check runs for minutes and people switch to other apps, but nothing said when it ended. The status bar now gives the time taken ("Done in 3 min 12 s"), and a macOS notification appears if the window is not in front (tracked with Tk's Activate/Deactivate events, since the focus calls still name a widget when another app is in front). Test `test_took_text`.

Function #5
- Open report, Command-O and Read the fix script did nothing at all when there was no report yet or the file had been moved. The status bar now says which.

Usability #5
- With ClamAV missing, Quick, Full and One folder could still be picked and only produced "not installed" at the end. They are greyed out and the choice falls back to No scan; the install hint stays below.

Design #6 (Fix plan, Other findings and AI help at 1060x760)
- Group rows in the Fix plan ("Update with Homebre", "Update through Softw") were cut off because they sit in the Program column. The window uses short group names (Homebrew, App Store, Software Update, By hand, By name only); the report keeps the long ones. Test `test_every_plan_group_has_a_short_title`.
- The "Exploited" heading was cut off. Column widths changed to 170/85/100/50/70/80.
- The note under the one-command box ran to four lines, was clipped, and squeezed the Commands list to nothing. It is two lines now: what the command updates and how many programs need another way. (Stacking the four step buttons in one column was tried and dropped: it made the Commands list vanish at the minimum size.)

Quality of life #6
- `--scan-path` without `--scan` was silently ignored; it now means `--scan custom`. A missing scan path and `--skip` of every part are refused up front instead of running a check that does nothing. Test `test_argument_checks`.

Function #6
- Selecting a group row after a program kept the previous program's steps on screen and its buttons live, though they then did nothing. The detail resets and the buttons grey out (checked in a live window).

Usability #6: clean (Explain with no model chosen is valid for LM Studio, which answers with its loaded model).

Design #7 (report malware, settings, coverage and limits sections in dark mode)
- The coverage paragraph read "1 have no CVE records under their name" and "0 more were matched by name", and its heading ("What was checked") did not match the nav link ("Coverage"). The sentence now agrees in number and leaves out zero counts; the heading is "Coverage".

Quality of life #7: clean.

Function #7
- The fix script opened Software Update twice, once for macOS and once for Safari. It opens each updater once and notes the second product. Plural fixes in the script comments and the "no exact fixed version" step. Test `test_script_opens_software_update_once`.

Usability #7: clean.

Design #8 (report fix matrix and virus sections in light mode; a real offline check of this Mac, output kept in a temp folder)
- The fix matrix filter box cut its own placeholder to "Filter: CVE, product, tex". It has a minimum width now.
- The "565 shown" count sat higher than the filter controls. The tool row centres its items.
- The command-line plan list printed "1 CVEs". It uses the plural helper.

Quality of life #8: clean.

Function #8
- Inside a sandboxed shell `codesign --verify` rejects every file, `/bin/ls` included, and the malware scan reported 13 well-known launch agents as "tampered". The scan now verifies `/bin/ls` once; if that fails, a "modified" verdict counts as unknown and a note says signatures could not be checked. Run outside the sandbox the same Mac shows none of them. Tests `test_modified_signature_is_reported`, `test_broken_codesign_is_not_called_tampering`.
- The tampered title read "runs an tampered program". Fixed to "a tampered".
- `brew info` sent Homebrew analytics (and could auto-update) even under `--no-network`; the sandbox log showed a connection to analytics.brew.sh. Every child process now gets `HOMEBREW_NO_ANALYTICS`, `HOMEBREW_NO_AUTO_UPDATE` and `HOMEBREW_NO_ENV_HINTS`; the rerun made no such connection.

Usability #8
- The report's "no scan" line only gave command-line flags, though most people run the window. It now says to pick a ClamAV scan in the window, gives the brew command, and lists the flags second.

Design #9 (the real report from this Mac, viewed locally and not kept)
- The report header printed the full network host name (a VPN domain on this Mac). A report is meant to be shared, so it now uses the short name, as the window title bar already did.
- python.org installs were named "Python 3.14.7 (python.org)" and then "installed: 3.14.7" under it. The name now carries only the release line ("Python 3.14 (python.org)", matching the framework folder); the product map accepts both forms, so older snapshots still match. Test extended in `test_versions_and_keys`.

Quality of life #9: clean. Retired after sweeps 7, 8 and 9.

Function #9
- Docker.app (Docker Desktop 4.x) had no product map entry, so it was matched by name against Docker Engine records (18.x, 19.x) and every release looked vulnerable to 8 old Engine CVEs. It now maps to `docker:desktop` and `docker:docker_desktop` and is compared by version; on this Mac that gave 5 real Desktop CVEs and dropped the 8 false name matches.

Usability #9: clean.

Design #10 (real report lower sections; window at the minimum size)
- Malware and virus titles still printed "1 key(s)", "site(s)", "file(s)", and the AI tab "model(s)". All use the plural helper now; no "(s)" is left in user-facing text.
- The VirusTotal hint under the key box was clipped at the default and minimum window sizes. The hint is now the box title ("VirusTotal API key (optional, sends file hashes only)"), and the ClamAV hint is one line ("Needs ClamAV: brew install clamav"). Labels that wrap to their own width were tried here and dropped: they widened the left column and cut the tab names.
- README: shortcuts, minimum size, remembered choices, finish notification, greyed-out ClamAV choices, test count; screenshots in `docs/screenshots` regenerated from the demo run.

Function #10: clean (full real check run end to end outside the sandbox; output kept in a temp folder).

Usability #10: clean.

### Stage 2 details

Tools: pyflakes (clean throughout) and ruff with E, F, W, B, UP, SIM, S, PL and RUF rules. Style-only rules that do not fit a Python 3.8, standard-library code base were not acted on (printf-style formatting, `zip(strict=)`, `capture_output`, positional-argument counts, unused names in tuple unpacking).

Code quality #1
- `malware_scan._BIDI` held the four bidirectional control characters as literal text, which makes the source line display differently from what it contains (the "trojan source" pattern ruff flags as PLE2502). Written as `\u` escapes.
- Errors raised inside `except` blocks in `ai.py` and `netutil.py` lost their cause (B904). They now chain with `from e`, or `from None` where the cause adds nothing.
- `report._commands` had an unused loop variable.
- `parse_install_history` tested the installer process name and then threw that result away; only the name test ever decided. The dead condition is gone. (`ai.extract_json` was on the list to check for returning a non-dict; it cannot, since it parses from the first `{` to the last `}`.)

Bugs #1
- `_fill_method` accepted an entry when either the formula or the cask name was valid, then built the command from the cask if there was one. A valid formula with an invalid cask produced a command with the invalid cask in it. Each name is now checked on its own and a bad one is dropped. Test `test_bad_brew_names_never_reach_a_command`.

Security #1
- The same fault was a shell injection path: an inventory snapshot from another Mac (`--inventory FILE`) with a valid formula and a cask such as `x; rm -rf ~` put that text into the fix script and into Run in Terminal. Closed by the fix above.
- Fix scripts were written to a fixed folder, `$TMPDIR/MacVulCheck`. With TMPDIR set to /tmp another user could create or swap that folder before Terminal runs the script, which often runs sudo. Each script now goes in its own `mkdtemp` folder (0700), is created with `O_EXCL`, and removes itself and the folder when done. Tests `test_fix_script_goes_to_a_private_folder`; a generated script was run and left nothing behind.
- CSV export wrote NVD descriptions and product names as they came; a value starting with `=`, `+`, `-` or `@` runs as a formula in a spreadsheet. Such cells get a leading `'`. Test `test_csv_cells_cannot_be_formulas`.
- `brew` and `clamscan` fell back to any match on PATH, which can name `~/bin` or `.`. The fallback now only accepts a folder that only root or the user can write. Test `test_tools_only_from_safe_folders`.
- `--vt-key` help now says the key shows in `ps` and shell history and points to `VT_API_KEY`.
- Held: `ai.protect_key` passes the API key to `security add-generic-password` on the command line, where `ps` can see it for a moment. Changing it touches credential storage and testing it means writing to the login keychain, so it is on the held list.

Code quality #2: clean.

Bugs #2
- An `iocs.json` whose top level was a list (or whose `sha256` was not a list) raised AttributeError outside the per-check guard, so the whole malware scan failed. It is now a note, and only 64-digit hex strings are taken. Test `test_bad_ioc_file_does_not_stop_the_scan`.
- A saved product mapping with a name pair written as a two-letter string (`"ab"`) passed as the pair ('a', 'b'), and non-string pairs got through to key building. Both are skipped. Test `test_saved_mapping_needs_two_names`.
- When the keychain refused an AI API key with "Remember" ticked, nothing was said, and the next start came up without the key. The status bar now says the key is used for now but not remembered.

Security #2: clean (saved AI mappings carry no update text and only database keys; the AI key is never written to the settings file in plain text; VirusTotal gets hashes only; every download URL is fixed https).

Code quality #3: clean.

Bugs #3
- On the first days of a year NVD may not yet publish that year's feed. Its `.meta` returned 404, the whole sync failed, and so the small "modified" feed with every recent change was never read. A 404 for the current year's feed is now logged and skipped. Test `test_new_year_feed_not_published_yet`.

Security #3: clean (report links: only http(s) URLs become links, tested; HTML escaping tested with script tags in every field; downloads are checked against NVD's published SHA-256 and rolled back on mismatch).

Code quality #4: clean. Retired after sweeps 2, 3 and 4.

Bugs #4
- In the same kind of sandbox that breaks codesign, `xprotect status` reports launch and background scans as disabled while they are on (checked on this Mac: "disabled" inside, "enabled" outside). The report then advised turning on something already on. The codesign probe moved to `macutil.codesign_works()`; when it fails, XProtect scan status is left unknown instead of read.

Security #4: clean (re-read actions, fix script rendering, report escaping and AI mapping storage after the sweep 1 to 3 changes). Retired after sweeps 2, 3 and 4.

Bugs #5
- The finish notification (quality of life #5) tracked only the main window's Activate/Deactivate events, so with the Explain window in front the app counted as in the background and would notify needlessly. The events are now bound for every window of the app. (Checked: a blocked `ps` already adds a "Process list not readable" note, so "0 processes" in a sandbox was explained in the report.)

Bugs #6 (independent review of matcher.py and inventory.py)
- Firefox ESR was flagged by plain Firefox vendor ranges: the ESR target also carries the `mozilla:firefox` key so NVD's ESR-marked CPEs match, and the vendor-range path lacked the ESR check the CPE path has. Vendor entries for the plain product are now skipped for an ESR target. Test `test_esr_ignores_plain_firefox_vendor_ranges`.
- A vendor entry with default "affected" and no versions was not treated as unbounded, so the one-year age cutoff never applied and 2017 records counted as confirmed findings. Test `test_vendor_record_without_versions_ages_out`.
- A hand-written `--inventory` file with a number as a version (`3.0`) crashed the scan on `.strip()`. Item fields and the macOS version are turned into text first; non-object items are skipped. Test `test_numbers_in_a_hand_written_inventory`.
- `parse_brew` keyed casks by the source app name when the cask renames it (`{"target": "Bar.app"}`), so the installed app never linked to its cask. Covered in `test_brew`.
- A pkg receipt named "Wireshark" matched the Homebrew formula entry before the app entry, because pkg items skip the kind filter. Formula entries are now a fallback for pkg items.
- (In the same commit: suggested settings in the window's findings list show their real severity, labelled "Suggested", and still sort below failed settings.)

Bugs #7 (independent review of fix_matrix, report, hardening, cve_fetcher, malware_scan, virus_scan, CLI; each finding reproduced before fixing)
- A Homebrew name ending in a newline (`zlib\n`) passed the shell-safety pattern, because `$` also matches before a final newline. The combined command then held a second line that Terminal would run. Now `fullmatch`. Added to `test_bad_brew_names_never_reach_a_command`.
- A launch agent running `bash "/path/my dir/x.sh"` was never checked: the arguments were joined and split again, so the script path became `/path/my`. The script is now taken from the argument list. Test `test_script_path_with_a_space_is_checked`.
- Two titles start with "Unsigned" and kept it when codesign found a tampered or ad-hoc signature. `_retitle` handles the capital. Test `test_retitle_keeps_capitals`.
- Reaching the file cap stopped only the current folder, so the note repeated once per remaining folder and the file count passed the cap. Test `test_file_cap_stops_the_whole_check`.
- `MAILTO=` and `PATH=` lines from `crontab -l` were reported as cron jobs (the filter covered only the files under /etc and /usr/lib). Test `test_cron_settings_are_not_jobs`.
- `--since` help said "only keep CVEs from YEAR on", but the recent-changes feed brings older CVEs too and none are removed. The help now says what it does: which yearly feeds are downloaded.
- Helper packages (Wireshark ChmodBPF, Docker vmnetd) added a second row with a stale version next to the app. `inventory.pick_receipts` drops a receipt when the app is installed. Test `test_helper_receipt_gives_way_to_the_app`. (Stage 2 M2.)
- Also: `tests/test_window.py` (Stage 2 M1) and README test count and file list (M4).

Bugs #8 (independent review of versioncmp, macutil, netutil, actions, ai, gui, gui_ai; each finding reproduced first)
- A connection that closed mid-body raised `http.client.IncompleteRead` (or `EOFError` for cut gzip), which is not an `OSError`. The VirusTotal lookup does not expect it, so the whole check ended as "The check failed" with no report. netutil now raises `OSError` for both. Test `test_dropped_connection_is_an_oserror`.
- `extract_json` sliced from the first `{` to the last `}`, so a model note with braces after the JSON gave "broken JSON". It now decodes the first object that parses. Added to `test_extract_json`.
- A reasoning model cut off inside `<think>` had its half-made reasoning read as the answer. Text after an unclosed `<think>` is now dropped, so the existing "may have run out of room" message shows. Added to `test_extract_json`.
- The window's database line opened `file:PATH?mode=ro` without escaping, so a `#` or `?` in the folder name made SQLite open a shorter path, leave an empty file there and report "Not downloaded yet". Now escaped with `pathname2url`. Test `test_database_status_with_a_hash_in_the_path`.
- `2.0.0-beta` sorted above `2.0-beta`: padding zeros were ignored only at the end. They are now skipped before a suffix too.
- A run of over 4300 digits in a version (damaged Info.plist) raised `ValueError` from `int()`. Numbers now compare as (length, digits). Both in `test_compare`.

Bugs #9 (regression review of every code change in Stage 2; version ordering checked for antisymmetry and transitivity over about 3 million triples, no faults)
- Sweep 6 made "all versions not listed as fixed" unbounded, but `affected_status` gives that text both for an entry with no versions and for one whose fixed lines the installed version misses. Old records with real fixed lines aged out as unversioned. Only an entry with no versions is unbounded now. Added to `test_vendor_record_without_versions_ages_out`.
- Sweep 7 passed the argument list to `interpreted_target`, so `sh -c "/x/agent --daemon"` gave the whole command string as the path, which does not exist, and the agent was skipped. A command string is split again when it is not an existing path. Added to `test_launch_helpers`.

Bugs #10 (end to end: a real offline check of this Mac outside the sandbox, results kept out of the repo, every odd result traced to its CVE record)
- Go 1.27.4 was "confirmed" vulnerable to CVE-2024-24787 (fixed in 1.22.3). The record holds two entries: the Go project's own (default unaffected, affected below 1.22.3) and an enrichment entry listing 1.21.0 and 1.22 as affected with default "affected". The second won. Now a verdict that rests only on a record's default is labelled "likely", and it is dropped when another entry for the product clears the version. Test `test_default_affected_is_a_guess`. On this Mac's snapshot the only change was that finding.
- Checked and left: Python 3.14.7 told to go to 3.16.0 is what PSF's records say until backport ranges are added; libssh2 "after 1.11.1" is NVD's open range; Firefox counts were checked in Stage 1.
- For Stage 3 (done, new features #2): the Go project names packages (`Go toolchain / cmd/go`, `Go standard library / net/http`), which the `go` map entry does not cover; some CVEs say "On Windows" only in the description and still match.

Bugs #11 (the real report and fix script read line by line, plus an independent review of the data passed between modules, with real runs for each `--skip` combination and hand-made snapshots)
- The real report told `python@3.15` "update to 3.16.0" with `brew upgrade python@3.15`, which stays on 3.15. Installs pinned to a release line (a versioned formula, or a python.org install named for its line) now get "the current release" as the target, and the newer line as a planned move, with `brew install python@3.16` for formulae. The note also goes into the fix script next to brew and Software Update commands. Test `test_versioned_formula_is_not_told_to_jump_lines`.
- `--inventory` checked that keys existed, not their types: `"os": null`, `"os": {"version": 14}` or a missing `os` ended in a traceback. The snapshot loader now settles the shapes; only a `software` list is required. Test `test_snapshot_shapes_are_settled`.
- A run that checked nothing (no CVE data with `--inventory`, or `--demo --skip vulnerabilities`) wrote a report saying "Nothing urgent was found" and exited 0. The first is now a failure naming the reason, the second a usage error. Tests `test_nothing_checked_is_a_failure`, `test_argument_checks`.
- The report said the fix script holds the setting commands, but the script was written only when the software part ran. It is now written when either part ran, and says "Settings were not checked" when they were not. Test `test_script_says_when_settings_were_not_checked`.
- Two copies of one app at different paths merged into one plan entry with every CVE counted twice and one copy's update method. Plan entries are now per install. Test `test_two_copies_are_two_plan_entries`.
- "Do these first" called XProtect findings Critical while every other view shows them as High. It uses the finding's own severity now.
- Coverage said "and macOS itself" when a snapshot had no macOS version. Both in `test_html_escapes_what_it_shows`.

Bugs #12 (regression review of sweeps 10 and 11)
- A "default affected" guess listed before a real inclusive range (`<= 1.6`, not an exact fix) stayed the best hit, and the sweep 10 veto then dropped both. A guess now never displaces or blocks a real range. Added to `test_default_affected_is_a_guess`, both entry orders.
- `openssl@3` counted as pinned to its line because of the `@`, so 3.1.4 was told to plan a move to a nonexistent `openssl@3.6`. A formula is pinned only when its suffix carries the full line (`python@3.15`, not `openssl@3`). Test `test_major_only_formula_follows_its_major`.
- With only the settings checked, Part 1 of the fix script was empty with no explanation. It now says "Software was not checked in this run." Added to `test_script_says_when_settings_were_not_checked`.

Bugs #13 (vendor and CPE shapes in the real database of 332,798 records, each checked against the parser; counts are version entries / records)
- An upper-case `V` prefix (`V10.24.24`, Siemens and Mendix) was refused: 3,912 / 637. Patterns are case-insensitive now.
- Range words: "23.1 and earlier versions", "macOS 2406 or earlier" (2,123 / 594), "before version 2024.2" (306 / 299) and "1.1.4 to 2.0.3" (298 / 131) were read as one exact version or dropped. Each is a range now.
- "2.6.x" (311 / 93) was an exact version that never matched; it is the 2.6 line now.
- "<4.4.18, <5.2.9, <6.0.7" kept only the last bound, so fixed 5.2.9 was reported affected (false finding, 11 records). Each bound is now the fix for its own line.
- `le: "<= 1.1.4"` (397 / 187, mostly WordPress plugins) was refused; the comparator is stripped.
- A version the vendor lists exactly as unaffected was reported affected when a wider entry came first (Kea, Hirschmann: 52 records). An entry naming exactly the installed version now decides, and an unaffected range wins over an overlapping affected one.
- A macOS CPE naming a security-update build (`10.14.6:security_update_2019-002`, 73 records) matched every 10.14.6. It cannot be confirmed without the update level, so it is not counted.
- An app CPE `*:rc2` (320 / 193) matched every version; it names one pre-release only.
- Tests `test_dialects_seen_in_real_records`, `test_one_fix_per_line`, `test_named_version_beats_a_wider_range`, `test_update_fields_name_one_build`. This Mac's own findings did not change (none of its products use these shapes).
- Not checked: `changes` lists are dropped when records are trimmed, and with no raw feeds on disk their number is unknown.

Bugs #14 (differential check: the matcher before and after sweep 13 run on all 115,299 vendor entries of the real database with 625,553 probe versions; 7,456 entries changed in 358 groups, 349 groups judged right)
- "Unaffected wins when ranges overlap" also fired for a wide unaffected range around a narrow affected one (BIND: affected 9.11.3-S1 to 9.16.50-S1 inside unaffected 9.0.0 to 9.20.10): 8 entries. The narrowest matching range now decides, with unaffected winning only between ranges that start at the same place. This also fixes 6 Mattermost-style records that were already wrong before sweep 13.
- "<12.0.2 FP6, <14.0 FP4" was split per line and lost the fix-pack word, so base 12.0.2 read as fixed. Bounds followed by a word are no longer split.
- Both in `test_named_version_beats_a_wider_range`.
- Left as found: `le: "V1 1.0.0.74"` (one record) reads as 1.1.0.0.74; an unaffected entry whose start equals its end means "below this" for some vendors and "this is the fix" for others (CVE-2026-87900); "5.12, 5.11, 5.10, 5.9 and older" covers only up to 5.9.

Bugs #15: clean. The differential run repeated against the committed matcher: 0 of 625,553 probes differ from the reviewer's verified copy, so the sweep 14 code matches what was checked. Tests, lint and the demo pass; this Mac's snapshot gives the same findings as before sweep 13.

Bugs #16 (fresh review of hardening parsers against this Mac's real output, XProtect parsing, the app walk, the report's JavaScript and window events)
- Firefox ESR was never detected: current Firefox has no `channel-prefs.js` (the channel sits in a framework binary), so ESR installs were named "Firefox" and the ESR handling never ran. `application.ini`'s `SourceRepository` (`mozilla-esr140`) is now read as well. Checked on this Mac: `release`. Test `test_firefox_esr_from_application_ini`.
- WhatsApp's display name starts with an invisible U+200E mark, so it missed its product map entry. Invisible format characters are removed from app names. Test `test_invisible_characters_leave_names`.
- clamscan exits 2 when a folder under ~ is unreadable (macOS privacy controls), and the stale-definitions warning mentions "database": a scan that ran and found something was reported as failed with "no virus definitions". Exit 2 now counts as a finished scan unless the definitions really are missing, and says some folders could not be read. Tests in class `ClamAV` (a stand-in for clamscan; ClamAV is not installed here).
- Rebuilding the plan list after a new result fired a late selection event that replaced "Software vulnerabilities were not checked" with "Select a program above". An empty selection now leaves the text alone. Added to `tests/test_window.py`.
- Left open: macOS 27 has no release name in `inventory.NAMES`, and this Mac has no file that names it (the licence heading no longer does), so it shows as "macOS 27.2.1" without a name.

Bugs #17: clean. Regression read of the sweep 16 diff: ClamAV exit codes 0, 1, 2 with and without hits, missing definitions, and other errors; `clean_name` on non-text values; an empty plan selection; the ESR pattern against `mozilla-esr140`, `mozilla-release` and `mozilla-beta`. Tests, lint, demo and the window test (outside the sandbox) pass.

Bugs #18 (review of scripts/, the AI tab, mapping approval and CLI exit codes)
- A mapping saved from the AI tab was built from the cleaned name ("Foo Bar Edition" for "Foo Bar x64 Edition") but matched against the raw one, so it showed as saved and was then never used. Saved mappings are now also tried against the cleaned name, in the matcher and in the tab's green "saved" marking. Test `test_saved_mapping_matches_the_full_name`.
- When the keychain refused to read a stored API key (locked, prompt denied), the empty key field was taken as "forget it" at the next settings save, including on window close, and the key was deleted from the keychain. An unreadable key is now kept. Test `test_unreadable_key_is_kept` (keychain calls stubbed; no real keychain touched).
- Switching provider while "Load models" or "Find local servers" ran filed the answer under the new provider (local model names saved as OpenAI's). The provider is fixed when the request starts. Test `test_models_go_to_the_provider_asked`.
- Usage errors exited 2, which `--help` documents as "something urgent was found". They exit 1 now; help text and README say so. Added to `test_argument_checks`.
- `redact` used `\b`, so a computer name ending in punctuation ("Chris MacBook Pro (2)", macOS's own rename) was not removed. Test `test_redact_names_ending_in_punctuation`.
- Checked clean: build_app.sh with spaces in paths and from another folder, bundled data files, screenshots.py hooks.

Bugs #19: clean. Regression read of sweep 18: `clean_name` is tried only for saved mappings; `_store_current` keeps URL, model and the Remember choice when it returns early, and a newly typed key takes the normal path; `find_servers` with another provider shown writes only the local settings; `_Parser.error` exits 1 with the usage text.

Bugs #20: clean. A full live check of this Mac outside the sandbox, compared with the first one of the evening: 721 findings in both, the only changes the intended ones (Go now "likely", python@3.15 planned as a move to 3.16); malware leads, settings results and XProtect results identical.

Bugs #21: clean. The settings checks the sandbox hides, run for real: `fdesetup status`, `launchctl print-disabled system` (the "=> enabled" lines read the right way round), `dscl` for root (absent key, root off), the Remote Management launchd file with ARDAgent running, `tmutil destinationinfo` ("No destinations configured"), `sysadminctl -screenLock status` (300 s passes at the limit), firewall and stealth mode. Every parsed result matches the Mac. Bugs retired.

Stage 2 closed: code quality and security retired after sweep 4, bugs after sweep 21. Every milestone below is done except M3, which is HELD.

### Stage 3 details

New features #1
- CVE records whose first sentence ties them to another operating system ("Google Chrome on Windows prior to ...", "Firefox for Android") matched Macs, because NVD gives such records a plain CPE with no platform. They are now left out and counted; the Coverage section says how many. Only a complete first sentence counts (descriptions are cut at 240 characters), and a sentence that also names macOS, Unix or "all platforms" keeps the record. On this Mac: 9 findings dropped, all correct (7 Firefox for Android, the Windows-only tarfile CVE under both Pythons); a random sample of 20 of the 5,343 records the rule excludes database-wide were all right. Test `test_records_for_another_os_are_left_out`. The demo goes from 565 to 561 findings.

Optimization #1
- Profiling the software check of this Mac's snapshot: `versioncmp._tokens` took 0.95 s of 2.3 s, re-splitting the same version strings about 320,000 times. It and `cve_fetcher.norm` are now cached (tokens returned as tuples so cached values cannot be changed). The check went from about 1.2 s to 0.57 s with the same 712 findings.

Visual #1
- The XProtect card in the window was coloured by detections even when XProtect was off. Its colour now answers "is it on?" (red when off, green when on), as the HTML report does; unresolved detections stay in the card text and lead "Do these first".

Usability #1
- Setting rows in the Other findings tab read "FileVault is on (now: Off)", and the column cuts that to "FileVault is on (now: ..." which reads as all clear. They now lead with the state: "Now: Off. Goal: FileVault is on". Tests updated.

Quality of life #1: clean. Read the full CLI output of a real run and every window tab at 1060x760: progress lines, the summary counts, the report and fix-plan paths with the "review it, then run it" note, Command-1 to 5 tab keys, and the copy and open buttons. Nothing to change.

Readability #1 (independent review, 10 items, all applied; behaviour unchanged: tests, the window test outside the sandbox, and the demo's CLI, JSON and fix-plan output are identical before and after)
- `gui.App.show_result` (96 lines) split into `_show_summary`, `_show_plan` and `_show_findings`.
- The window keeps its tab frames (`summary_tab`, `plan_tab`, `findings_tab`, `log_tab`) and selects and renames tabs through them, not by number.
- `malware_scan.check_hot_files`: the per-file checks moved to `_check_hot_file`; the walk keeps only the counting and the file cap.
- `ai.Client._chat`: the server-sent-events loop moved to `_read_stream`.
- matcher: the two OS regex pairs renamed by what they read (`_PLATFORM_OTHER_OS`/`_PLATFORM_MAC` for vendor platform lists, next to `_platform_ok`; `_DESC_OTHER_OS`/`_DESC_ALSO_MAC` for descriptions), with a note that they treat "unix" in opposite ways.
- `cve_fetcher.DESC_MAX_CHARS = 240` named, and `other_os_only` points at it.
- `Matcher.run` docstring lists `unversioned` and `other_os`; `_eval_configs` names `node_ok` and `best_hit`.
- `inventory.parse_brew` docstring describes the real cask values; loop names `cask` and `formula`.
- The CLI's fix-script call reads `vuln['plan'] if vuln is not None else None`.

New features #2
- The Go project's own CVE records name the package, not Go: vendor "Go standard library" or "Go toolchain", product "net/http", "crypto/tls", "cmd/go" (28 products, 82 records). 67 of them were never compared, as only `golang:go` was mapped. A product map entry can now name every product of a vendor (`('Go standard library', '*')`, key `vendor:*`); both stores look these up by key prefix (SQLite through the index with a `>= 'v:' AND < 'v;'` range). Go now sees 239 records instead of 172. Go 1.24.0 goes from 44 to 87 findings and 1.27.0 from 1 to 26; a read of the 26 found every range on the 1.27 line with a later fixed release. The real ranges also clear CVE-2024-24787 (fixed in 1.22.3), which a loose "golang go 1.22" entry had flagged on 1.27.4: on this Mac's snapshot that false positive is the only change. `golang:crypto`/`net` (the x/ modules, versioned apart) stay out. Tests `test_go_package_records_match_the_toolchain`, `test_every_product_key_finds_the_vendor_only` (the first fails on the old code).

Readability #2 (independent review of report, fix_matrix, actions, hardening, macutil, virus_scan; 10 items applied; the demo and the real snapshot give byte-identical HTML, CSV and fix scripts before and after)
- report: the Remediator history line read a `days` key nothing sets, with 30 as fallback; it now names `virus_scan.HISTORY_DAYS`. `first_steps` budget in named constants. The severity breakdown span list built once (`_severity_line`); matrix headers in `_MATRIX_HEADERS`.
- fix_matrix: `is_brew_update` replaces the same three-part test in four places (with actions); `sh_quote` shared with actions, which had a copy; `_fill_method` split, the Software Update path in `_fill_softwareupdate`, both "fixed only in a newer ..." sentences from `_line_note`.
- The Software Update pane URL is written once (`fix_matrix.SOFTWARE_UPDATE_URL`), not three times.
- macutil: `read_plist` and `read_plist_list` share `_load_plist` and one error tuple.
- virus_scan: the mdatp real-time value and the clamscan success rule spelled out in named steps; `ok` is now always a bool (it could hold the hit list).
- New test `test_macos_fix_in_a_later_major_is_noted`, and the release-line test checks the whole sentence, so the merged sentence builder is pinned.

Optimization #2
- Timing each inventory step on this Mac: system_profiler 1.93 s, `brew info` 0.65 s, the rest under 0.03 s, run one after the other. `brew info` now runs in a worker thread while system_profiler runs. Collection went from 2.03 s to 1.57 s (two runs each) with a byte-identical inventory.
- A networked run asked `COUNT(*)` (0.08 s, a walk of the id index) only to learn whether the database was empty; `CveStore.is_empty` asks for one row instead.
- Profiled the software check again: 1.6 s in all, spent in criterion matching and record decoding; nothing else worth changing.

Usability #2
- The fix matrix told people to "Update Python 3.9 (python.org) to 3.16.0a2 or later": an alpha. Vendor ranges often end at the first pre-release with the fix. Such a row now reads "Update Python to 3.16.0 or later (the fix first shipped in pre-release 3.16.0a2)". "a" and "b" count only with a number after them, as OpenSSL's 1.1.1b is a release. On this Mac's report 5 rows change (3.15.0a6, 3.16.0a2). Test `test_pre_release_fix_points_at_the_release`.

Visual #2: clean. The HTML report in dark and light mode, read top to bottom on the demo: cards, "Do these first", the plan groups, Commands with copy buttons, the matrix with filter, Coverage and Limits. Contrast, spacing and badges hold in both schemes.

Quality of life #2: clean. The report's section links, the matrix filter and severity select, copy buttons, and the fix plan opening with the "review it, then run it" note.

New features #3
- Product map: gitleaks, cloudflared and lz4 (Homebrew), LM Studio and Notion (apps). Chosen from the programs on this Mac with no mapping that have Mac-relevant CVE records; Battle.net (Windows builds named one by one) and Proton Mail (records about the web client) left out. On this Mac gitleaks moves from "possible match by name" to a counted finding.
- Mapping gitleaks showed a vendor-range dialect: "< 8.30.1 affected" with a default of affected, description "prior to 8.30.1", flagged 8.30.1 itself as likely affected. When every affected range ends in an exclusive bound and the installed version is at or past all of them, the default no longer makes a guess. "Through X" bounds and single listed versions keep it, as they name no fix. Differential over all 115,299 vendor entries and 625,553 probes: 682 entries change, every change affected to unknown; a random sample of 20 all read "before X"/"prior to X" with the probe at or past X. Test `test_default_affected_stops_at_a_named_fix` (fails on the old code).

Readability #3 (independent review of everything changed in Stage 3; 8 items applied; demo and real-snapshot outputs byte-identical, window test passes outside the sandbox)
- `_eval_configs` no longer reuses the loop name `m` for the chosen criterion (`crit`); `action_for` names its match `pre`.
- report budget constants renamed for what they limit (`_STEPS_THROUGH_MALWARE`, `_SETTING_STEPS_RESERVED`).
- cve_fetcher writes the vendor-wide suffix once (`_ALL_PRODUCTS`).
- actions imports `sh_quote` directly; `_load_plist` drops its redundant `empty` argument.
- Two lines over 130 characters wrapped like their neighbours; docstrings on `sh_quote` and `_check_hot_file`.
- Considered and kept: the HTML "Do these first" list says "FileVault is on (now: Off)". The window changed to "Now: ... Goal: ..." because its column cuts text off; the report shows the whole line, so it stays.

Visual #3
- Regenerated the README screenshots (the demo now has 561 findings). In them the Fix plan's group rows ("Homebrew (5)") were white bars across the dark list: their colour was a fixed light grey, while the list follows the system appearance. They now use the system colour `systemWindowBackgroundColor3` with `systemLabelColor` (#e7e7e7 band, black text in light mode; #363636, white text in dark), with the old fixed colours as a fallback for a Tk without those names. Window test passes outside the sandbox.

Usability #3
- Some settings report their current state as a sentence ("FileVault is Off.", "1 waiting: macOS 14.8."), so the sweep 1 row format gave "Now: FileVault is Off.. Goal: ...". The trailing full stop is dropped before the format. `test_findings_rows` uses such a value now (fails on the old code).

Quality of life #3: clean. Other findings and AI help tabs on the demo at 1060x760: the action buttons follow the selected row (Run fix greyed for settings that need a person, Open Software Update offered), the AI tab explains what is sent where, saved mappings open from the tab. Quality of life retired (sweeps 1 to 3 clean).

Optimization #3
- Timed the other checks on this Mac, outside the sandbox: virus 1.5 s warm (3.7 s on a cold log cache), nearly all of it the 30-day `log show` query for XProtect Remediator, which cannot be cut from here; settings 0.25 s; malware 0.87 s, of which 0.72 s was `resolve_signatures` running codesign for 15 programs one after the other. Those checks now run in a pool of 8 threads: the malware check takes 0.33 to 0.5 s with the same 5 findings.

New features #4
- The two "possible matches by name" left on this Mac were both about another kind of product: an "Authenticator" browser extension and the ProtonMail web client, matched to Mac apps of the same name. For apps matched by name only, a record whose first sentence says it is about a browser extension, web client, WordPress plugin, language package or library, or a phone app is now skipped, unless the same sentence names a desktop or Mac app ("the desktop app and browser extension before X"). Database-wide the rule covers 9,976 records, almost all WordPress plugins; mapped products are not affected. Test `test_name_match_skips_records_about_another_kind_of_product` (fails on the old code).

Optimization #4: clean. The software check on this Mac's snapshot now takes 0.7 s. Records decoded for more than one program: 1,178 of 22,990 (5 %), so a decode cache would gain little; CPE parsing and version tokens are already cached.

Visual #4 and usability #4: clean. A full offline check of this Mac (kept out of the repo) read top to bottom in the HTML report: the four cards, "Do these first", the matrix rows with "likely" and pre-release wording, the Virus scan, Malware scan and Suggested system changes sections with their copy buttons, Coverage and Limits.

Usability #5
- With all four summary cards filled (virus, malware and settings checked), their wrapped text pushed the Summary tab's buttons (Open report, Read fix script, Reports folder, Copy updates) below the bottom of a window at its 1060x760 minimum. The button row is now packed before the "Do these first" list, which asks for 4 lines instead of 10 and takes what is left. At the same size the row was then 564 wide for 587 of buttons, so "Reports folder" was cut: the ClamAV folder and VirusTotal key fields ask for 20 and 24 characters instead of 26 and 30 (they still stretch), giving the tabs 617, and two labels are shorter ("Read fix script", "Copy updates"; README updated). Window test passes; README screenshots regenerated.

Visual #5: clean. Every tab in light mode at 1060x760 (the earlier sweeps looked at dark mode): group bands, severity colours, disabled buttons and the white text panes all read well.

New features #5: clean. The real snapshot's coverage list has no more programs with Mac-relevant CVE records left unmapped (the rest are games, small utilities and libraries with no records, or records about other platforms), and no name-only matches remain.

Readability #4 (fourth independent review, 8 items, plus 2 places where the text said more than the code did)
- Unused code removed: `versioncmp.cpe_pair`, `macutil.defaults_read`, `inventory.newest_update_date`, the unused `auto_updates` field of `parse_brew`, and `macutil.TOOLS` entries no module calls.
- `actions.run_in_terminal` lost an `admin` argument it never read.
- The two Docker entries in the matcher map now sit together under one comment saying why there are two.
- The summary's virus key `realtime` is `launch_scans`, the XProtect setting it reports (`realtime` stays in the Windows Defender dict, where it is the real name).
- `gui_ai.explain` names its progress argument `line`; `macvulnscan.py` uses `PARTS` instead of repeating the four names.
- The malware check's note offered sudo for "the system login items database", which it never reads; it now names only root's cron table.
- `gui.notify` runs osascript by its full path from `macutil.tool`, like every other command.
- Lint clean, 125 tests pass, window test passes outside the sandbox, demo and real-snapshot reports identical to before (timestamps masked).

Optimization #5: clean. The offline check of this Mac's snapshot runs in 0.6 s end to end (0.96 s of it under the profiler is the matcher, already looked at in sweep 4); the window module imports in 61 ms.

Usability #6
- The CLI's error paths, which earlier sweeps had not walked: a missing `--inventory` file printed Python's "[Errno 2] No such file or directory" and a broken one printed the JSON parser's message, neither saying which option or file was at fault. `load_snapshot` now says "cannot read the inventory snapshot FILE: reason" and "FILE is not valid JSON (...)", and the not-a-snapshot message names the file. `test_snapshot_shapes_are_settled` checks all three (fails on the old code). The other paths read well: every part skipped, `--demo` with `--skip vulnerabilities`, `--scan custom` without a path, a missing `--scan-path`, and an empty data folder with `--no-network`.

Visual #6
- The HTML report at phone width (375 px), which earlier sweeps had not looked at. The page itself does not scroll sideways (tables scroll inside their own frames), but in the fix matrix tables the "How" column was squeezed to about 114 px, so each row was up to 699 px tall, several screens per product. The last column of every prose table now has a minimum width of 18em (the commands table and number cells are left alone): matrix rows are at most 258 px, findings rows 153 px. At desktop width the matrix is unchanged and the findings table's tallest row drops from 132 to 111 px.

New features #6: clean. The inventory reads both Applications folders (with a folder walk when system_profiler lists nothing), Homebrew, installer receipts, Python frameworks and pending Apple updates. Global npm and pip packages are not read; their advisories are filed per package ecosystem (OSV, GHSA) rather than as NVD CPEs, so this matcher could only guess by name. Carried to the Stage 4 review as a gap.

Optimization #6: clean. Demo run 0.11 s, full test suite 0.85 s; the demo profile is led by writing the JSON report (0.04 s). Optimization retired (sweeps 4 to 6 clean).

Readability #5 (fifth independent review, 12 items; 11 fixed)
- The malware summary said "N launch agents and daemons, M other autostart entries", but M already counted the launch items. CLI and HTML now say "M autostart entries (N of them launch agents and daemons)".
- Same name, different meaning: `macutil.clean_name` (strips invisible characters) is `strip_invisible`, leaving `matcher.clean_name`; hardening's menu-path strings are `SOFTWARE_UPDATE_PATH` and `SHARING_PATH`, apart from the button tuples in actions.
- One `SEVERITY_ORDER` in `mvs/__init__.py` replaces three copies (hardening, malware_scan, gui's `SEV_RANK`); `fix_matrix.SEVERITY_RANK` stays, as it ranks the other way for `max()`.
- Counts and checks worked out twice now come from one place: `hardening.summarize` for fail/warn/pass, a new `virus_scan.protection_on` for the XProtect card.
- One word per idea: the CLI and HTML said "recommended" for what the window calls "suggested" (now "suggested" everywhere); the fix script said "exploited in the wild", everything else "exploited in real attacks".
- Stale text: the inventory docstring said python.org Python came from installer receipts (it comes from /Library/Frameworks); `_lead_if_unsigned` also raises ad-hoc and invalid signatures, so it is `_lead_unless_signed`.
- Repeated literals: `cve_fetcher.DB_FILE` and `NVD_CVE_URL`; the HTTP user agent follows `__version__` (it said 1.0).
- gui.py: two handlers use `_selected_plan()` instead of copying it; three labels use `wrapping_label` (new `min_width` and first `wraplength` arguments) instead of copying its resize binding. Summary and Fix plan tabs checked at 1060x760.
- `ai.py` imports `matcher.COMPANY_WORDS` (was private).
- Not done: dropping the unused `up_to_date` key from the antivirus entries, as it would change the JSON report's shape for anyone reading it.
- Report output against the previous commit: only the "exploited in real attacks" lines of the fix script differ. Lint clean, 125 tests pass, window test passes.

Visual #7
- At 1060x760 the AI help tab's last column heading was cut to "CVE records by r". It is "Name matches" now, which fits its 130 px and matches the hint below the table ("Orange rows already match CVE records by name only").

Usability #7: clean. Summary, Fix plan, Other findings and AI help at 1060x760 after the sweep 5 label and count changes: the Settings card says "7 suggested", the same word as the Other findings rows; the Area column keeps "Suggested" for settings worth changing but not failing, which is why they sort after the ones to fix.

New features #7
- With `--no-network`, or when the NVD update fails, the check runs on whatever CVE data is on disk, and the only sign of its age was the "last synchronised" date under Coverage. When the data is more than 14 days old the run now adds a note (CLI, report and window): "The CVE data is N days old (last updated DATE), so CVEs published since then are not checked. Run without --no-network to update it." Test `test_old_cve_data_gets_a_note`. This Mac's data is from today, so its report has no note.

Visual #8 and usability #8: clean. Every tab at 1440x900 (recent sweeps looked only at the 1060x760 minimum): the four cards share the width evenly, "Do these first" and the findings list take the extra height, the detail pane wraps at its width, and the Summary buttons keep "Copy updates" apart on the right.

New features #8: clean. Went over what a run tells the user about its own limits (data age, skipped parts, privacy-blocked folders, root-only cron table, name-only matches): each now has a note in the CLI, the report and the window.

Readability #6 (sixth independent review, 5 items, all fixed)
- The `cve_fetcher` module docstring said the store keeps both kinds of applicability data and that the yearly feeds are the only source; it keeps NVD configurations when present and the vendor ranges otherwise, and also reads the "modified" feed.
- The CLI said "N withdrawn" for a count the feed log calls "removed", which also covers records dropped for naming nothing that runs on a Mac: now "removed".
- `gui.summarize` returned card figures, while `hardening.summarize` (which it calls) returns status counts: renamed `card_figures`.
- A conditional colour that picked the same value both ways is gone; a test comment about Suggested rows moved to the assert it describes and uses the window's word.

Usability #9
- In the Fix plan and Other findings lists only a double-click acted on a row. Return now does the same (copy the command, open the settings pane); README updated; the window test checks both bindings (fails on the old code).
- The stale-data note from new features #7 told window users to "run without --no-network", an option the window does not show. It now says to tick "Download updates first" in the window or leave out `--no-network` on the command line.

Visual #9
- A full offline check of this Mac (kept out of the repo), read in the browser at desktop width. With the sweep 5 wording, a Mac whose autostart entries are all launch items read "24 autostart entries (24 of them launch agents and daemons)". One helper, `malware_scan.autostart_text`, now gives "24 autostart entries (all launch agents and daemons)", "3 autostart entries (1 of them ...)" or "no autostart entries" for the CLI and the report. Test `test_autostart_text`.

New features #9: clean. This Mac's fix script read top to bottom: each program says why it is not a Homebrew update, how to do it by hand, how many CVEs have no exact fixed version, and when the fix is only on a newer release line.

Usability #10: clean. The CLI's `-v` output on the demo: the products line, the severity line and one row per product with its target version, then the report paths with a hint on the fix script.

Visual #10: clean. The HTML report in dark mode at 1280x800 (earlier sweeps used light mode): cards, severity tags, the "exploited" marker, links and the matrix filter all keep their contrast.

New features #10: clean. The CSV has priority, CVE, severity, CVSS, KEV, product, installed version, vulnerable range, fixed version, confidence, action, date and both links, with a byte-order mark so Excel reads it as UTF-8. New features retired (sweeps 8 to 10 clean).

Usability and visual stop at the cap of 10 sweeps: each found a last real issue in sweep 9 (Return on list rows and the stale-data wording; the autostart line), both fixed and tested, and sweep 10 was clean.

Readability #7 (seventh independent review, 3 items, all fixed)
- The matcher comment on macOS records with no fixed version said that without a later update on record a CVE "counts as open"; with no update history at all the code drops it. The drop is intended (otherwise every open-ended macOS record is reported on a snapshot without history), so the comment and the report's Limits line now say so.
- `check_ransomware` and `check_hot_files` repeated the same folder probe and depth-limited walk: one `_walk(base, depth)` generator now. A live malware check of this Mac gives the same findings, notes and file count before and after.
- The window test's Return-binding check sat inside an unrelated scenario; it now stands before it.

Readability #8 (eighth independent review, 1 item, fixed; 2 small comment fixes it mentioned also made)
- `actions.malware_action` tested for "Launch item" and "Defence evasion" categories, which no check produces; a maintainer would look for a check that does not exist. Only "Autorun" stays.
- The `fix_matrix` docstring said "one row per CVE" (rows are per finding: a CVE in one program); the `_WEB_APP` comment named only Chrome and Edge while the pattern also covers Brave and Chromium.

Readability #9 (ninth independent review, 1 item, fixed)
- The new run comparison counted findings (a CVE in one program) under a helper named `_open_cves`. The counts stay as they are, since the report's "N open CVEs" headline counts the same way, but the helper is `_open_findings` and the docstring says what is counted and that `new_ids` holds distinct ids.

Readability #10 (tenth independent review): clean apart from one docstring that did not say `new_ids` stops at 20 ids, now fixed. It checked the new `--schedule-plist`, `stale_note` and run comparison code against their docstrings and tests. Readability stops at the cap of 10 sweeps; the last three found 1, 1 and 1 small items, all fixed.

Stage 3 closed: quality of life retired after sweep 3, optimization after sweep 6, new features after sweep 10; readability, usability and visual stopped at the 10-sweep cap with their last finds fixed.

### Stage 5 details (re-audit, counters reset)

Bugs #1, security #1, code quality #1 (two independent reviews, one for bugs and code quality, one for security; every finding reproduced by the reviewer and checked here by a test that fails on the old code)
- Remembering the AI key in the keychain never worked: `security` was not in `macutil.TOOLS`, so `tool('security')` looked for a file named `security` in the current folder and the run failed with "security not found". Worse, a file of that name in the current folder would have been run with the key on its command line. `TOOLS` has `/usr/bin/security` now, and `tool()` returns '' for any name outside the table instead of a relative path (security, code quality). Tests `test_system_tools_resolve_only_by_table`. The keychain write itself is still not exercised here (M3 held).
- A malformed `report-*.json` in the output folder (`meta` null, `vulnerabilities` a list, findings that are not objects) crashed the run after the whole check, with no report written. The comparison now skips any report whose shapes are wrong (bugs, security).
- A hand-named copy such as `report-before-reinstall.json` sorted above every dated report, so the run compared itself with it; and a folder name with `[` broke the glob. `report.report_files` takes only `report-YYYYMMDD-HHMMSS[-N].json`, newest first, with the folder escaped; the window's "latest report" uses it too (bugs).
- Two runs in the same second wrote the same file names and the second replaced the first. `report.unused_stamp` adds `-2`, `-3`... (bugs). Test `test_report_folder_odd_files`.
- A snapshot whose update dates are not text (`"installed_on": 5`) crashed the matcher with a TypeError. `load_snapshot` blanks such dates (bugs). Test in `test_snapshot_shapes_are_settled`.
- "Explain (AI)" on a malware finding sends its detail, which can hold a full command line, while the privacy text said only program names, versions, publishers and CVE text leave the Mac. `ai.redact` now also removes values shaped like credentials (an Authorization header, `--password x`, `token=...`, `api_key: ...`) and the privacy text names finding details. Plain prose such as "password manager" or "improper auth: bypass" is left alone. Test `test_redact_removes_credentials` (security).
- Not changed: two different snapshot files with the same name are compared with each other, since the host and mode match; renaming the snapshot avoids it, and comparing OS versions as well would break the comparison across a macOS update.

Bugs #2, security #2 (two independent reviews focused on the code added since the midpoint, `mvs/packages.py` and `--packages` first; every finding reproduced by the reviewer with fakes, no network, and checked here by a test that fails on the old code)
- An HTTP error status from osv.dev (429, or 404 on one advisory) crashed the run after every other part had finished, with no report written: `netutil.HttpError` was a plain Exception and both handlers caught only OSError. `HttpError` is now an OSError, which every caller already treats as network trouble (its own handlers come first, so their 404 handling is unchanged), and `run_packages` also turns a ValueError, TypeError, AttributeError, KeyError or HTTPException into a note (bugs, security). Test `test_packages_lookup_failure_keeps_the_report`.
- A malformed OSV answer crashed the same way: `vulns` entries that are strings, `results` that is a dict, integer ids, `aliases` holding null, `summary` a number, `affected` or `ranges` entries that are strings, `database_specific` a string. Every server value is type-checked before use. An id that does not look like an OSV id (`../x?y`, a space, CRLF) is dropped before it reaches a URL, and a record is used only when it carries the id it was asked for (bugs, security). Test `test_packages_odd_osv_answers`.
- A git commit id could be offered as the version to update to: PyPA records carry GIT ranges next to the ECOSYSTEM range, and the commit hash was read as a version. GIT ranges are skipped (bugs). In `test_packages_osv_lookup`.
- Old egg-info folders (`six-1.16.0-py3.9.egg-info`) were read as package `six-1-16-0`, version `py3.9`, so the lookup asked about a package that does not exist. The name now ends at the first `-` (the format escapes `-` in names) and a `-pyX.Y` tag is dropped (bugs). In `test_packages_inventory`.
- The terminal's "update to" could name a version that one advisory still covers (a fix on one line inside another advisory's reopened range). Each finding keeps its affected ranges, and `by_package` picks the lowest named fix outside all of them, or none (bugs). Test `test_packages_update_clears_every_range`. Live check with made-up packages: jinja2 2.10 to 3.1.6, lodash 4.17.15 to 4.18.0, urllib3 1.24.1 to 2.8.0, each confirmed against the per-advisory ranges.
- `ai.redact` missed `user:pass@host` in URLs, `AWS_SECRET_ACCESS_KEY=`, `curl -u user:pass`, `mysql -pPASS`, Cookie headers, bare `sk-`, `ghp_` and `AKIA` keys, and left the tail of a quoted value with spaces. Its Authorization pattern had two whitespace runs around an optional word, which took 12 s on 40,000 spaces. It is now a list of patterns with no adjacent unbounded repeats (0.03 s on the same input) (bugs, security). In `test_redact_removes_credentials`.
- "Open advisory" opened whatever `url` the report JSON on disk held, `file://` included. `actions.package_action` rebuilds the osv.dev link from a validated id (security). Test `test_package_action_url_comes_from_the_id`.
- `unused_stamp` looked only for the JSON, while the HTML was written first, and two runs could pick the same name between the check and the write. It now reserves the JSON with an exclusive create, also treats an existing HTML, CSV or fix plan as taken, and the JSON is written first (bugs, security). In `test_report_folder_odd_files`.
- Checked, not changed: `--schedule-plist` from the packaged app would point launchd at a temporary folder, but the packaged app opens only the window, which has no schedule option, so the option is reachable only from source.

Code quality #2 (independent review of the Stage 5 code; demo report, JSON and fix plan byte-identical before and after, timestamps masked)
- `--schedule-plist` with `--packages` wrote a job that never checked packages, and said nothing. The job now carries `--packages`; the help text and README say so. In `test_schedule_plist`.
- `packages.py` had its own two severity orders (one dict, one list that raised on an unknown name); both use `SEVERITY_ORDER`.
- Lowest or highest version by hand-written loop in `packages.fixed_version` and `fix_matrix._max_version`: now `min`/`max` with `cmp_to_key(compare_versions)`. `packages.is_affected` is `versioncmp.version_in_range`.
- `netutil` read and wrapped a cut-short answer the same way in two places: one `_read` helper.
- `HttpError` listed next to `OSError` it now subclasses; a leftover `or ''` in `ai.redact`.
- Tests: a note assertion repeated in weaker form, and a separate `test_redact` for the home folder and host name, folded into `test_redact_removes_credentials`.

Bugs #3, security #3 (independent reviews of the whole repo with the sweep 2 changes first; every finding reproduced by the reviewer and checked here by a test that fails on the old code; demo HTML and fix plan unchanged, JSON gains only `update_hint` on plan entries)
- Run buttons ran the commands stored in the report JSON. The window shows the newest report from disk at start, so anything able to write the reports folder could put `; curl ... | sh` after a `sudo defaults write`, and the confirm dialog cut each line at 67 characters, hiding the tail. Commands now run only from a check made in the open window (a report read back from disk says to press Run check first), the dialog shows every command in full, and Homebrew commands are rebuilt from the checked formula and cask names (`fix_matrix.run_command`) instead of taken from the entry (security). Tests in `test_plan_entries` and the window test.
- The fix plan's "Open" site came from any step, and steps include the app's own name: an app called "Zoom from evil-site.example/login" made the button open that site. The site now comes only from the product map's update text, kept on the plan entry as `update_hint` (security). In `test_plan_entries`.
- Redirects: urllib copies every header onto a redirected request, so a 302 to another host received the VirusTotal `x-apikey` (and the model client's Authorization), and https could fall back to http. `netutil.SafeRedirect`, used by netutil and the model client, refuses https to http and drops key and cookie headers when the host changes (security). Test `test_redirects_keep_keys_home`, two local servers.
- `ai.redact` gaps: a quoted value cut off by the 300-character limit, `curl --user`, `sshpass -p`, `redis-cli -a`, `aws_secret_access_key VALUE`, Slack, GitLab and Google keys, private key blocks, signed-URL signatures, other accounts' `/Users/name` folders and the home folder in another letter case. Added; the keyword pattern's unbounded `\w*` (18 s on 100,000 characters, unreachable behind the 300-character cut) is now `\w{0,40}`. It also masked ordinary text: `Tokenizer::parseError`, "password reset token: validation", "tokend: started". After a colon only a quoted value or one holding a digit is masked now. Over 60,000 real CVE descriptions 22 change, and those are header and password examples quoted in the CVE text. The privacy text and README now say "common password and key forms" and that others may get through (bugs, security). In `test_redact_removes_credentials`.
- OSV events were read in listed order; OSV evaluates them in version order, so `[fixed 2.0, introduced 1.0]` made everything from 1.0 up affected and dropped "update to". Events are sorted, a `limit` event ends a range, and an entry that lists only `versions` counts those versions (bugs). In `test_packages_update_clears_every_range`.
- A report file holding `null` (or with no `meta` object) stopped the window at start with a TypeError. `gui.latest_report` skips it (bugs). Test `test_window_skips_report_without_meta`.

Code quality #3 (independent review of the sweep 2 and 3 changes; demo report, JSON and fix plan byte-identical before and after, timestamps masked)
- `combined_command` (the window's "update everything" line and the report's) still used the raw `brew`/`cask` values, so a plan read back from disk could put a bad name in it while the count, from the checked `brew_steps`, said 0. One `brew_names` check now feeds the plan builder, `run_command`, `brew_steps` and `combined_command`. In `test_plan_entries`.
- `netutil._open` turned only HTTP error statuses into the OSError family; a connection dropped in the status line raised `http.client.HTTPException`, which is why `run_packages` listed it. One `_cut_short_as_oserror` wraps the open, the read and the gunzip; `run_packages` no longer needs the extra name. The opener is built once. In `test_http_post_json`.
- The `=` and `:` credential patterns had their own keyword lists and disagreed (`credential: "x1"` passed); one `_KEY_WORDS`.
- `functools.cmp_to_key(compare_versions)` built in four places (once per sort key call): `versioncmp.version_key`. `affected_ranges` ran twice per finding; `fixed_version` now takes the ranges. `fix_matrix.SEVERITY_RANK` was a second severity table; `severity_rank` derives from `SEVERITY_ORDER`. `plan_action` looped over a one-item list and its docstring still said "named in the steps".

Bugs #4 (independent review of the sweep 3 changes and the rest; reproductions run on a clean `git archive` copy)
- The demo's fix plan names real Homebrew packages (git, openssl@3, Firefox), and after "Try it on sample data" its Run buttons would upgrade them on this Mac: the gate only refused reports read from disk. `gui.run_refusal` now holds the reason Run is refused, set for a report read back from disk and for any result with a mode note (the demo, a snapshot of another Mac). In the window test, which errors on the old code.
- Redaction cut ordinary CVE text: "the Set-Cookie: header ..." lost the rest of the line and "Missing authorization: attackers" lost a word, in the CVE descriptions Explain sends. A Cookie header is masked only when it holds `name=value`, and an Authorization value only after a scheme word (Basic, Bearer, Token, Digest) or when it is quoted or holds a digit. `/users/name` in lower case is now treated like `/Users/name`. In `test_redact_removes_credentials`.
- An OSV `limit: "*"` event (the schema's "no limit") was read as a fix named `*`. Skipped now. In `test_packages_update_clears_every_range`.
- Not changed: "credentials= option" loses the word after `=`; an `=` right after a credential word is rare in prose, and loosening it would let `password= hunter2` through.

Security #4 (independent review of the whole repo; every finding reproduced by the reviewer; each test fails on the old code, the malware one by not finishing)
- The malware scan's command-line patterns for Python one-liners, AppleScript password dialogs, AppleScript shell code and quarantine stripping had two `.*` each and were tried from every position: a 4 KB command line took 1 s and 36 KB did not finish in 2 minutes. Any process sets its own arguments, and the scan reads them from `ps`, launch plists, cron and shell profiles, so malware could stall the scan. The second part of each pattern is now a lookahead, and text past 8,192 characters is not matched. 100 KB of padding takes under 0.05 s. In `test_suspicious_commands`.
- Open buttons on a report read from disk followed what the file said: an `update_hint` naming any site, and any `open "..."` command in a setting check (an App Store link, say). The site must now be one the product map names (`actions.MAP_SITES`) and a settings link one of the tool's own pages. In `test_settings`.
- A ClamAV folder named like an option (`--remove=yes x`, from the saved choices file) reached clamscan as an option. The folder is passed as an absolute path. In `test_shell_script`.
- Control characters in a program name (a terminal escape) reached the echo lines of the Terminal script and could redraw what the window shows. `macutil.strip_invisible` drops control characters as well as format characters, and the script strips its title and labels. In `test_shell_script`.
- Noted, not changed: `matcher.clean_name` is quadratic, 5.6 s on a 64 KB name; names from system_profiler are at most 255 bytes, so only a hand-made `--inventory` snapshot can reach it.
- Held: the AI settings file stores the address and the keychain reference apart, so an edited settings file can send a saved key to another address, and a hosted API may be given as `http://`. Binding the key to its address and requiring https change how a credential is stored and sent (see Held for approval).

Code quality #4 (independent review of the sweep 4 changes; demo report, JSON and fix plan byte-identical)
- `setting_action` kept an `open "..."` branch that no real check reaches (the one check that emits it has a page in `SETTING_PAGES`), with a list of two "known pages" and a comment promising more. An `open` step is now neither run nor opened; `_KNOWN_PAGES` is gone.
- The colon value pattern in `ai.redact` was written out twice: `_COLON_VALUE`.
- A dead `t and` in `run_clam_scan`.
- Tests in the wrong place: the ClamAV path check moved from `test_shell_script` to its own `test_custom_target_is_absolute` (with the empty path), a redaction case from `test_plan_entries` to the redaction table, and the off-map hint check from `test_settings` to `test_plan_entries`, now asserting where the button goes (the CVE page). A `MAP_SITES` assertion that another test already covers is gone.
- Not changed: the window refuses Run for any result with a mode note; today only the demo has one in the window, and an `--inventory` snapshot added later should be refused too.
- One suite run (of 21) had an error while two reviewers were running the same suite in this folder; 20 runs in a row after it passed.

Bugs #5, security #5 (independent reviews of the sweep 4 changes and the whole repo; each new test fails on the old code; demo outputs and a real snapshot's offline result byte-identical before and after; live osv.dev lookup of made-up packages unchanged)
- The sweep 4 malware fix was wrong twice: text past 8,192 characters was not checked, so padding hid `curl ... | sh` or a Python one-liner, and the lookaheads dropped the order of the parts, so `python3 .../socket.socket_test.py -c 3` and an AppleScript with "password" before "display dialog" became findings. Each check is now a chain of steps searched in order on each line, each from where the last one ended; `next` steps (the old `[^|;&]*`) are looked for at the first separator only, and a failed try resumes after it. Linear: 500 KB of padding in 0.03 s, nothing cut (bugs). In `test_suspicious_commands`.
- Report files were written through whatever sat at their names: a link planted after the JSON name was reserved made the run overwrite the link's target, which matters when the check runs as root into a folder its user can write. `report.new_file` removes what is there and creates the file exclusively, without following links; the HTML, JSON, CSV and fix plan all use it (security). Test `test_report_files_replace_links`.
- No size limit on answers: a gzip bomb from osv.dev, VirusTotal or NVD's .meta was unpacked whole, and a model server could send without end. `netutil._body` (GET and POST) stops at 32 MB packed and unpacked, a damaged gzip is an OSError, a short body is still caught by Content-Length; model answers stop at 4 MB (security). Test `test_answers_have_a_size_limit`.
- Quadratic parsing of outside text: `ai._strip_thinking` (`<think>` repeated, 5 s on 140 KB) now uses `str.find`; `matcher.clean_name` and `parse_ranges` cut their input to the length of a real name or version (8.8 s for an 80 KB name in a snapshot); a damaged NVD feed element that never ends stops at 64 MB instead of being parsed again on every chunk (security). Test `test_huge_or_odd_input_stays_fast` (now part of `test_huge_or_planted_input`).
- `strip_invisible` (sweep 4) joined words split by a tab or line break, so "Google\nChrome" no longer matched; a control character is now a space (bugs). Same test.
- `ai.redact` missed cookies given to curl as `-b`/`--cookie` (bugs). In `test_redact_removes_credentials`.
- Not changed: `parse_scutil_proxy` is quadratic, 0.7 s on its worst input, which is the output of `scutil --proxy`, not outside text. A ClamAV hit for a file whose name holds a line break can show a second, made-up path; it only changes what is shown and revealed in Finder.

Code quality #5, security #6 (independent reviews; each new test fails on the old code; demo outputs and a real snapshot's offline result byte-identical; a full offline check of this Mac gives the same 712 CVE findings and 5 malware leads as before)
- A named pipe stopped the scan for good: plain `open()` on a FIFO waits for a writer, and the scan opens files in /tmp and /Users/Shared (any user can make one there), launch agent folders, shell profiles, cron tables and app bundles. The test suite itself hung on one left in the temp folder. `macutil.open_regular` opens without blocking and refuses anything but a regular file (with a size limit where one fits); every read of a found file uses it (security).
- A binary plist nested 5,000 levels deep raised RecursionError: as an app's Info.plist it ended the run with no report, as a launch agent it stopped the launch item check. RecursionError and MemoryError are plist errors now, and plists over 16 MB are skipped (security). Test `test_huge_or_planted_input`.
- Files written through links under sudo: the CVE feed download, the snapshot, the schedule plist, the AI and window settings, the user products file and the iocs.json copy (which a dangling link would have created elsewhere) all use `macutil.new_file`, moved from report.py so fix_matrix needs no function-level import; the .command script too (security, code quality). In `test_report_files_replace_links`.
- A gzip answer cut short passed as a shorter answer; `_body` checks the stream ended (code quality). In `test_answers_have_a_size_limit`.
- `parse_range` and `parse_ranges` now cut the version text the same way, with the reason in one place; the malware comment says quadratic, not cubic; the model "too long" message is built once.
- Tests: the OutsideInput class is gone; its tests sit in Hostile, Network and Reports, the think-tag checks in AiMisc and the name check in Inventory.
- The README said file contents never leave the Mac; Explain on a shell profile, cron or hosts finding sends up to 300 characters of the flagged line. It says so now (security).

Bugs #6 (independent review of sweep 5 on a `git archive` copy; each new test fails on the old code; demo outputs and a real snapshot's offline result byte-identical; a full offline check of this Mac gives the same 712 CVE findings and 5 malware leads)
- Splitting command lines with `splitlines()` hid pipes the old patterns caught: a launch agent script with `curl ... |` on one line and `bash` on the next (a normal shell continuation), and `curl ...\x1e | sh` or U+2028 before the pipe, which the shell keeps inside a word. Lines are now split on newlines only, after joining lines that end in `\`, `|` or `&`.
- The AppleScript checks needed their parts in order, so `set c to "/tmp/.agent"` before `do shell script c`, or a password prompt built in a variable first, went unflagged. Those parts are now searched anywhere after `osascript`. Both in `test_suspicious_commands`.
- `unused_stamp` reserves the JSON name by creating the file, but `write_json` deleted and recreated it, so a second run starting in that gap got the same stamp and the first run failed with FileExistsError. `write_json` now writes into the reserved file when it is still the empty single-link regular file that was made, and replaces anything else. In `test_report_folder_odd_files`.
- A gzip answer cut short: already fixed at HEAD by code quality #5.

Bugs #7, security #7, code quality #6 (three independent reviews on `git archive` copies; each new test fails on the old code; demo outputs and a real snapshot's offline result byte-identical; a full offline check of this Mac gives the same 712 CVE findings and 5 malware leads)
- Shell startup files and cron tables still went through `splitlines()` line by line, so the sweep 6 joining never reached them: a `.zshrc` with `curl ... |` and `bash` on the next line, or `\x1e` before the pipe, gave no finding, and a cron line was split into two Low findings (bugs, security). Profiles now use `_shell_lines`, which returns each command with the line it starts on; cron splits on newlines only. Test `test_profiles_and_cron_keep_pipes_whole`.
- A lone `&` at the end of a line joined it to the next, so `nohup ./agent &` followed by `ls /tmp/x` became a High finding. Only `|`, `||`, `&&` and `\` continue a line now (bugs).
- After an operator the shell skips blank and comment lines, and `|\` then a newline is a continuation too; all three were missed. Joining is matched per physical line, so 50,000 continued lines take 0.17 s (bugs, security).
- Download-and-run forms not flagged: `| /bin/bash`, `| sudo -E bash`, `| env sh`, `|& bash`, `| "bash"`, `bash -c "$(curl ...)"` (the one-liner Mac stealer lures ask people to paste) and `bash <(curl ...)`. The pipe target may carry a path, sudo or env with options, or quotes, and a new check covers a shell given `$(curl` or `<(curl`. No new part can run past a separator, and the padded-input timing test covers them (security).
- JSON read with plain `open()` from folders the user owns: a FIFO named like a report hung the compare with the last run and the window's start, and `[` nested 200,000 deep raised RecursionError, which ended the run with no report. `macutil.load_json` opens regular files only, with a size limit, and turns too-deep nesting into ValueError; reports, settings, the snapshot, the user products file, the known-bad hash list and npm `package.json` files use it (security, code quality).
- A streamed AI answer counted only answer text toward its 4 MB cap, so one endless line was read whole (2 GB in the reviewer's test). Lines are read with a limit and the whole stream has a cap (security). Test `test_stream_lines_have_a_size_limit`.
- The database sync time is escaped in the HTML report like every other value (security hardening; the value is made locally).
- `launch_items` repeated the plist loading in macutil; `macutil.load_plist` returns None for unreadable files and the error tuple and size limit are private again. The cron job filter is one function; the "larger than" error in `_body` is built in one place; report.py imports macutil like the other modules (code quality).
- README: Explain sends a short list of hosts entries, SSH key comments or proxy addresses for those rows, not a hosts file line; `mvs/netutil.py` is in the file list; 149 tests (code quality).
- Tests: the window, tool table, redaction and autostart tests moved to the classes they test; the four tests that call `mvs.packages` directly sit in a new Packages class; the gui and gui_ai local imports removed (code quality; more were left, see code quality #7).

Bugs #8, code quality #7 (independent reviews on `git archive` copies; the security #8 review is reported with sweep 9; each new test fails on the old code; demo outputs and a real snapshot's offline result byte-identical; a full offline check of this Mac gives the same 712 CVE findings, 5 malware leads and 24 autostart entries)
- Regression from sweep 7: a comment line ending in `|` or `\` joined the next line, and the joined line was then skipped as a comment, so `# | Aliases |` above `curl ... | sh` hid it. A comment never continues now, and a `|` or `\` inside a trailing comment (`export A=1 # see C:\`) does not either (bugs, code quality).
- The `sh ... $(curl` check from sweep 7 matched any `.sh` path with an unrelated `$(curl` on the line (a dynamic-DNS cron job, a prompt that shows the public IP) and missed `eval "$(curl ...)"`, `source <(curl ...)` and `. <(curl ...)`. It now needs what runs the download: eval, source or `.` with `$(curl` or `<(curl`, or a shell with `-c "$(curl` or `<(curl` (bugs).
- `curl -s "https://x/?a=1&b=2" | bash` and `curl ... 2>&1 | sh` went unflagged: the `&` in the URL or redirection was taken as the end of the command. Quoted text is skipped whole and `&` in `2>&1` or `>&-` is not a separator (bugs).
- `| /usr/bin/env bash` and `| env -i PATH=/bin sh` went unflagged, and the base64 rule still used the old pipe pattern; all pipe rules use `_PIPE_TO`, which allows a path before sudo or env and `NAME=value` words (bugs, code quality).
- `--inventory /dev/stdin` and `--inventory <(cmd)` stopped working in sweep 7: the snapshot is a path the person names, so `load_json(named=True)` opens it as given (bugs). Test `test_snapshot_from_a_pipe`.
- A streamed AI answer cut off mid-chunk raised a raw `IncompleteRead`; it is "stopped answering" now (bugs). Test `test_stream_cut_short_is_a_model_error`.
- An `ai_settings.json` that is not an object, or has a provider entry that is not one, stopped the window from opening. `macutil.load_json_dict` returns `{}` for any of these and the AI, window, user products and npm readers share it (bugs, code quality). Test `test_damaged_settings_file`.
- `MAILTO = me` (spaces around `=`, which crontab allows) counted as a cron job (bugs).
- `load_json` says "too large" for MemoryError, not "nested too deeply"; unused `ok` results are `_ok`; README says 188 products, the real map size (code quality).
- Tests: the cron tests no longer read this Mac's `/etc/crontab` (the old mock patched a function no longer used); every import in test_mvs.py is at the top (two more and test_window's followed in code quality #8); the report, window and package action tests moved to Reports, Window and FixActions; temporary homes are removed after each test (code quality). 152 tests.

Security #8 (on 724a26d), bugs #9, code quality #8 (three independent reviews on `git archive` copies; each new test fails on the old code; demo outputs and a real snapshot's offline result byte-identical; a full offline check of this Mac gives the same 712 CVE findings, 5 malware leads and 24 autostart entries)
- Regression from sweep 8: quotes were paired from the end of the curl match, so a quote closed after curl, or an escaped quote, paired with a later one and hid the pipe: `echo "$(curl ...)" | bash -s "tok"` went unflagged. Each line is now read from its start by one tokenizer (escapes, quoted spans, comment starts, separators) that gives the comment-free text and the unquoted `|`, `;` and `&`; the text inside each quoted span is read the same way and checked as a command too (up to three levels deep), so `bash -c "curl ... | sh"` still counts (bugs, code quality: the two quote-skipping scans and the two comment rules are one).
- A trailing comment was matched as code: `export PATH=/x # installed with: curl ... | sh` was a High finding. Comments are dropped before matching, and `;#` starts one (bugs, code quality). A `#` inside a quoted script is only dropped when that script is checked on its own, so a single-step rule can still match the comment text in the outer line (`bash -c "true # security dump-keychain"` is flagged); left as is, since it errs toward a finding.
- Still missed: `| sudo -u root bash` (an option with a value), `| tee f | bash`, `| exec`, `command`, `nice`, `nohup` or `time` before the shell, `| (bash)`, `| { sh; }`, ksh, backtick downloads, curl named by path inside `$(...)`, `eval --`, `bash -lc` and `zsh --login -ec`, `sh -c "x=1; $(curl ...)"` and `python3 -c "$(curl ...)"`. All are caught; `curl | sudo -u root tee` and `echo $(date) $(curl ifconfig.me)` stay clean, and padded inputs of 40,000 to 500,000 characters each take under 0.2 s (security, bugs).
- Under sudo, the CVE database (and its -wal, -shm and -journal files), the data, feeds and reports folders followed links the user could plant: a dangling `cvedb.sqlite` link made root create a SQLite file at any path, for example in `/etc/sudoers.d`. `macutil.refuse_user_links` refuses, when run as root, any path that goes through a link not owned by root (macOS's own `/var`, `/tmp` and `/etc` are root's); `new_file`, the database, the feed folder and the reports folder use it (security). Test `test_root_does_not_write_through_user_links`.
- A pipe renamed over the downloaded feed hung the sync; feed files are opened as regular files only (security). Test `test_feed_file_swapped_for_a_pipe`.
- An escape code in a launch agent label reached the terminal and could hide the rest of the output; finding titles drop control characters, and npm and pip names with them are skipped. The label is quoted in the suggested `launchctl bootout` command, so a label like `x; curl ... | sh` cannot become a command to paste (security). Test `test_plist_text_in_titles_and_fixes`.
- Shell profiles, cron, hosts and key files had no size limit (a sparse 256 MB `.zshrc` took 18 s and 543 MB); they are skipped over 4 MB (security). Test `test_oversized_startup_file_is_skipped`.
- Redaction missed `--auth-token`, `--client-secret`, `--authtoken`, `--passphrase`, `--webdav-pass`, `*_PASS=`, `docker login -p`, `vault login`, Slack webhook URLs and npm and Vault tokens. Any option whose name contains a secret word as a whole part is covered now, while `--passive`, `--keychain` and `--tokenize` stay (security).
- One damaged earlier report (`"findings": 5`) ended the next run before any report was written; window settings with `"parts": [...]` stopped the window opening; `"remember": "maybe"` in the AI settings broke every save; a garbage status line from the AI server came through as a raw BadStatusLine (bugs, code quality).
- The ransomware check's file cap now stops the whole check with a note and a capped count, like the hot-file check; one temp-folder pattern for the nohup, chmod and xattr rules; `plural()` for three hand-made plurals; `load_json_dict` in the report and window readers; `load_json`'s docstring says `named` skips the checks (code quality).
- Tests: the hot-file and ransomware tests no longer walk this Mac's `/Users/Shared` and `/tmp` (`SHARED_ROOTS` is patched), the window test uses an empty data and reports folder, one cron helper, the padded-input test limits each input instead of the sum, the saved-mapping test sits in AiMapping (code quality). 159 tests.

Code quality #9 (on 39588cb; independent review on a `git archive` copy; demo outputs and a real snapshot's offline result byte-identical; a full offline check of this Mac gives the same 712 CVE findings, 5 malware leads and 24 autostart entries)
- `suspicious_command` and `check_shell_profiles` each held the quoted-span loop; it is one function, `_suspicious_line`, and the profile check no longer repeats the comment test `_shell_lines` already does.
- The ransomware and hot-file checks each built the same capped folder walk with its own note and count; `_capped_walk` does it once. Four text reads with the same size limit and decoding (cron, profiles, hosts, SSH keys) use `_read_text`.
- `ai.py` listed `(OSError,) + netutil.CUT_SHORT` three times; it is `_NET_ERRORS`. A redundant variable in the feed folder's link check, a stale comment on the quote skipping and a one-sided quote strip went.
- The macutil docstring says what the safe reads and writes protect against, under sudo too.
- README: what sudo refuses, and that commands starting programs from temp folders are flagged.
- Tests: the saved-mapping test moved to AiMapping (the sweep 8 note said it had; it had not), `test_plural` sits in a Helpers class, the clean-home test no longer filters out real folders (they are patched away since sweep 8), the ransomware file count is exact, and temporary folders come from `mkdtemp()` without repeating `TMPDIR`. Wording here: the tokenizer note no longer says "scanned once" (quoted spans are read again), and the comment note says what still matches.

Bugs #10, security #9 (on 39588cb; two independent reviews on `git archive` copies; root steps run with `is_root` patched, nothing under real sudo; each new test fails on the old code; demo outputs and a real snapshot's offline result byte-identical; a full offline check of this Mac gives the same 712 CVE findings, 5 malware leads and 24 autostart entries). Bugs reaches its cap of 10 sweeps here.
- Regression from sweep 9: process arguments and launchd `ProgramArguments` are an argument list joined by spaces, not shell text, and a program picks its own argv[0]. A plist with `Program=/bin/bash` and `ProgramArguments=['#', '-c', 'curl ... | sh']` gave no finding, as did `/usr/bin/env #=1 /bin/sh -c ...`. `suspicious_command(..., shell=False)` treats `#` as an ordinary character; the process and launch item checks use it (bugs, security). Test `test_arguments_are_not_shell_text`.
- A quoted string across lines hid the next command: in `echo "<newline># " ; curl ... | sh` the second line read as a comment, while the shell closes the quote and runs curl. Newlines inside quoted spans are joined before lines are split (security); a backslash-newline inside double quotes followed in code quality #10.
- `$(true)#; curl ... | sh` (`)` before `#` does not start a comment in the shell), `curl URL${u#|} | sh` (`${...}` is one word), `curl $'http://e/\'x' | sh` (ANSI-C quoting) and `|\` or `|&` at the end of a line followed by a blank or comment line all went unflagged (bugs, security).
- Still missed: `| s\h`, `| "ba"sh`, `c""url`, `| ${IFS}sh` (words are matched again with quotes, backslashes and `${IFS}` removed), `| DEBUG=1 sh`, `| arch -arm64 bash`, `| caffeinate -i bash`, `| timeout 9 bash`, one or two filters between curl and the shell (`| gunzip | sh`, `| rev | xxd -r -p | sh`), `sh <<< "$(curl ...)"` and `curl -o /tmp/p ...; sh /tmp/p`. All are caught; `curl | gunzip | tar x`, `curl ifconfig.me | rev` and `curl -o /tmp/x.tgz ... && tar xf ...` stay clean, and the padded-input timing test still holds (security).
- The nohup rule flagged `nohup ollama serve > /tmp/ollama.log 2>&1 &` as High because the log went to /tmp; the temp path must now be what nohup runs, perhaps through a shell or interpreter (bugs).
- Under sudo a hard link planted as `cvedb.sqlite-shm` (a user can hard-link `/etc/sudoers` into their own folder) made root overwrite the target with SQLite bytes. `user_link` counts a regular file with a second link, so the database files refuse it (security).
- The reports folder was checked for links once, then the compare with earlier reports (which a user can slow down with large files) ran before the JSON name was reserved; swapping the folder for a link in that time put a root-owned report anywhere. `unused_stamp` and `write_json` check again. A swap between that check and the `open` is still possible in principle; closing it needs every write made relative to one folder descriptor, which is a larger change than the gap justifies here (security).
- Under sudo a `--out` path through a user link was refused only after the whole check had run, so the results were lost; it is checked first now and again before writing (bugs). In `test_root_does_not_write_through_user_links`.
- An escape code in an app's version (`3.0.16\x1b[2J`) reached the terminal and the fix script comment; versions go through `strip_invisible` like names (security). Test `test_app_version_escape_codes_are_dropped`.
- Explain could send secrets from cron lines and launch agent commands: `//user:pw@host` with no scheme, `mongodump -p`, `security add-generic-password -w`, `--oauth2-bearer`, `curl -u :TOKEN`, `--proxy-user`, `curl -E cert:pw`, `STRIPE_KEY=`, `?key=`, `-H "X-Auth: ..."`, `ngrok authtoken`, `zip -P`, `7z -p`, `openssl -k`, `smbclient -U user%pw`, `lftp -u user,pw`, `--pw`, `--pin`, `--credentials`, `pw=`. All are removed now. The other way round, a bare `--key`/`-key`, any `--*-file` option and a value that is a path or the word "option" are kept, so `openssl req -key server.key`, `--key-file /etc/ssl/k.pem` and "--root-password option" read as written (security, bugs).
- The Firefox channel files had no size limit (a 1 GB sparse file took 2 GB of memory); they are capped at 1 MB (security).
- Left as is: `os.makedirs` for the data folder runs before the link check, so under sudo a planted link can at worst make an empty root-owned folder (security, low).
- README: 161 tests.

Code quality #10 (on e9b2d9f; independent review on a `git archive` copy; demo outputs and a real snapshot's offline result byte-identical; a full offline check of this Mac gives the same 712 CVE findings, 5 malware leads and 24 autostart entries). Code quality reaches its cap of 10 sweeps here.
- `_TOKEN` was compiled without DOTALL, so a backslash-newline inside double quotes ended the quoted span: `echo "a\<newline># b" ; curl x | sh` was missed. Fixed with `(?s)`; in the test list.
- `_join_quoted` had a branch for "no token matches", which cannot happen (the word run matches newlines), and its own copy of the comment-start rule; both use `_starts_comment` now. A one-element tuple test became `tok[0] in '\'"$'`; the `${IFS}` test in `_plain_words` checks the first character.
- The separate `tee` rule only took `| tee`; tee is one of the `_MIDDLE` filters now, so `| /usr/bin/tee f | sh`, `|& tee f | sh` and `| tee f | gunzip | sh` are caught, while `| tee /tmp/sh.log` and `| sudo -u root tee /etc/x` stay clean.
- `timeout` took only options without values, so `| timeout -s KILL 9 bash` was missed; it takes options the way the other wrappers do. The `_PIPE_TO` comment is reflowed and its example is the real one.
- Comments: the `s\h` example (it read `s\\h`, which the shell does not run as sh), why a CRLF file's `\r` is dropped, and the redaction note on adjacent repeats (the header rule's value now starts with a non-space).
- `ai.py`: the `?sig=` rule joined the URL query rule.
- `user_link`'s docstring, its error message and the README sudo line now say a file with a second hard link is refused too.
- `unused_stamp` creates the JSON with mode 0o666 before the umask, like the other report files; `write_json` spells its folder like `new_file`.
- Tests: each command list has the comment for what it holds; the temp-folder, nohup and interpreter rules are checked by their reason text; the redaction test has one removal list and one keep list; the report name reservation has its own test, `test_report_name_is_reserved`. 162 tests (165 after the approved changes).
- This log: the security #9 row says what was left as is.

Security #10 (on e9b2d9f; independent review on a `git archive` copy; each changed test fails on the old code; demo outputs and a real snapshot's offline result byte-identical; a full offline check of this Mac gives the same 712 CVE findings, 5 malware leads and 24 autostart entries). Security reaches its cap of 10 sweeps here, so Stage 5 closes with all three categories at the cap.
- Exponential time in `_PIPE_TO`, from sweep 9: an option's optional value could also be read as a `NAME=value` word or as the next wrapper, so `curl x | sudo -u sudo -u ... nope` tried 2^n readings. 24 repeats (about 200 characters) in a process's arguments held the process check for 24 s, and each one more doubled it, so a program could stall the scan that looks for it. An option value now never contains `=` and is never a wrapper name, so each word has one reading; 40 repeats take under a millisecond and are in the padded-input test.
- `${...}` was one token with nothing checked inside, from sweep 9, so `echo ${x:-$(curl ... | sh)}`, `: ${x:=$(curl ... | bash)}`, the backtick form and bash 5.3's `${ cmd; }` ran a download unseen. The body is checked as a command now; `${x#|}` and `${#a}` stay clean.
- Quadratic time on `\`-continued lines, from sweep 9: the `|\` check searched the whole joined command on every line (200,000 characters took 16 s). It searches the line just added, and lines are joined once at the end.
- `curl -so`, `-fsSLo`, `--output` and `> /tmp/a.sh` before `sh /tmp/a.sh` were missed by the temp download rule, as were `wget -P` and `--output-document`. All are caught; `curl -o /tmp/k.json ...; jq . /tmp/k.json` stays clean.
- `| $'sh'`, `| $'\x62ash'` and `| $'\163h'` (ANSI-C quoting, which bash and zsh decode) are decoded before the second match.
- Redaction removed setting words (`--password-store basic`, `--auth none`) and, for `-H name:` with no quotes, the rest of a CVE sentence; and it kept secrets starting with `/`, `.` or `~` (one base64 key in 64 starts with `/`). A value counts as a path only with two slashes or a leading `~/`, `./` or `../`; setting words are kept; an unquoted header value is one word with a digit.
- Left as is: the `${...}` token ends at the first `}`, so an expansion whose body holds a brace (`${x:-$(curl ... | awk '{print}' | sh)}`) is cut early; `--public-key-pin VALUE` and `SIGNATURE=adhoc` lose their values. The first needs a nesting-aware tokenizer for a rare form; the other two err toward removing text before it leaves the Mac.

## Stage 4: midpoint review

### What you might be missing
1. Nothing told you what changed between two checks. Every run writes a JSON report, but the next run never looked at it, so "is this new?" needed a manual diff. Built (1426111): each run compares its open CVEs with the newest earlier report of the same Mac and kind of run in the same folder and says "Since the check of DATE: N new open CVEs, M closed" in the terminal, the HTML report, the window's Summary heading and `meta.since_last` in the JSON. Test `test_compare_with_previous_report`.
2. No CI. The 128 tests ran only when someone ran them. Built (5854e6b): `.github/workflows/tests.yml` runs pyflakes and the suite on macOS with Python 3.9 and 3.14 on every push and pull request. It first runs when the held push goes out.
3. The README promises Python 3.8. Checked: every file parses with the 3.8 grammar, and the suite and demo pass on the Mac's own Python 3.9.6. 3.8 itself is not installed here and has no arm64 build on GitHub's macOS runners, so CI starts at 3.9.
4. Python and Node packages are not checked (the Limits section says so). Their advisories are filed per package ecosystem (OSV, GitHub advisories), not as NVD CPEs. Planned as Stage 5 milestone M5.
5. A check runs only when someone starts it. Planned as Stage 5 milestone M6: a launchd job file the user can load themselves, so nothing is installed for them.
6. Two items wait for your approval and are listed under Held: pushing the local commits, and moving the AI key off the `security` command line (M3).

## Plan and milestones

### Stage 2 plan
M1. Window smoke test in the suite
- Goal: a change that breaks the window's result display fails a test, not only a manual look.
- Tasks: `tests/test_window.py` opens `gui.App` on a hidden root, runs the demo, calls `finish`, checks the plan tree, the findings empty state, the selected tab, the status text and the group titles; skips where Tk cannot reach a window server.
- Done when: it passes outside the sandbox and skips inside it. Status: done (bugs sweep 7).

M2. Helper receipts do not shadow the app
- Goal: Wireshark and Docker helper packages (ChmodBPF, vmnetd) do not add a second row with an old version next to the app.
- Tasks: `inventory.pick_receipts` drops a receipt whose runtime name is already an installed app; several JDK receipts stay, as several JDKs can be installed at once.
- Done when: `test_helper_receipt_gives_way_to_the_app` passes. Status: done (bugs sweep 7).

M3. API key off the command line
- Goal: the AI key never appears in `ps` while it is stored.
- Tasks: pass it to `security -i` on stdin; test against the real login keychain with a dummy item.
- Done when: a stored and read-back dummy key works. Status: done after the owner's approval (see Approved after the audit).

M4. Docs match the code
- Goal: README file list, test count and window notes describe what ships.
- Tasks: test count 118, `tests/test_window.py` listed, window behaviour section checked against gui.py.
- Done when: the README numbers match `unittest` output. Status: done (bugs sweep 7).

### Stage 5 plan
M5. Python and Node packages
- Goal: pip and npm packages installed for the whole Mac are checked, since their advisories are filed per ecosystem and not as NVD products.
- Tasks: `mvs/packages.py` reads dist-info and egg-info folders in python.org, Homebrew and user site-packages and `package.json` in the global node_modules (scoped packages included); `--packages` (and an off-by-default window box) looks them up with OSV's batch query, reads each advisory, keeps one finding per CVE per package (the GitHub record when it carries a rating), and picks the lowest fixed version above the installed one. Results go to the terminal (one line per package with the version that clears every advisory), a "Python and Node packages" report section, the JSON, and the window's Other findings with an "Open advisory" button. `--no-network` skips the lookup with a note; `--demo` and `--inventory` refuse the option. `netutil.http_post_json` added.
- Done when: unit tests with a fake OSV pass, a live lookup of made-up packages returns real advisories, and the window fits at 1060x760. Status: done. Tests `test_packages_inventory`, `test_packages_osv_lookup`, `test_packages_option_needs_this_mac`, `test_http_post_json`. Live check with jinja2 2.10 and lodash 4.17.15 (not this Mac's packages): 11 advisories, "jinja2 2.10: 6 advisories, update to 3.1.6 or later". The first label, "Python and Node packages (asks osv.dev)", widened the left column and cut "Reports folder"; a note line under a shorter label pushed the VirusTotal field off; the box now reads "Python/Node packages (osv.dev)" and everything fits.

M6. Scheduled checks
- Goal: a weekly check without starting it by hand, with nothing installed behind the user's back.
- Tasks: `--schedule-plist FILE` writes a launchd job (Monday 09:00, same `--out`, `--data-dir` and `--skip`, log in the reports folder) and prints the commands to turn it on and off.
- Done when: the file passes `plutil -lint`, its command starts from another folder, and `test_schedule_plist` passes. Status: done. Loading it into launchd was not tried here: that changes this Mac's login items, which is the user's call.

## Close the Gaps

Each gap: what it is, why it matters, and the fix with how it was checked.

1. CI has never run.
   - Why: the workflow (`.github/workflows/tests.yml`, Stage 4) only starts on GitHub, and the push is held, so no run exists to show the suite passes on a clean macOS runner.
   - Fix: ran the workflow's own steps here on both of its Python versions: `pyflakes macvulnscan.py mvs tests scripts` clean, `python -m unittest discover -s tests -v` passes on 3.9.6 (the Mac's own) and 3.14. The suite also passes on 3.11, 3.13 and 3.15 (no tkinter there, so 12 window tests skip). The first GitHub run happens with the held push.
2. Python 3.8 is promised but not tested.
   - Why: the README says 3.8 or newer; 3.8 is not installed here and GitHub's arm64 macOS runners have no 3.8 build, so the claim rests on no run at all.
   - Fix: every Python file parses with the 3.8 grammar (`ast.parse(..., feature_version=(3, 8))`), and a search for standard library calls added after 3.8 (`removeprefix`, `functools.cache`, `zoneinfo`, built-in generics, `X | None`, `zip(strict=)` and others) finds none. The README now says the tested range is 3.9 to 3.15 and that 3.8 is checked for syntax and library calls only. Installing 3.8 to run the suite would mean downloading and running an installer, so it was not done.
3. The release app was not rebuilt after the audit's changes.
   - Why: the app bundles its own copy of `mvs`; a module added during the audit (`netutil`, `packages`) and left out of the bundle would break only the app.
   - Fix: rebuilt with the project's PyInstaller spec from `build/venv` into the scratchpad (not `dist/`). All 16 `mvs` modules are in the bundle and the app stayed up for 8 seconds with no error in its log. Not signed or notarised; that is the release workflow's job.
4. The scheduled job (M6) was never run by launchd.
   - Why: launchd starts the job from `/` with a minimal environment, which a run from Terminal does not test.
   - Fix: the written plist passes `plutil -lint`, and its exact command run from `/` with `env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME=...` and `--no-network` gives the same 712 CVE findings and 5 malware leads as a normal run. Loading it into launchd was not done: that adds a login item, which is the owner's choice (the README gives the two commands).
5. Malware command checks can never be complete.
   - Why: security sweeps 5 to 9 each found more ways to spell download-and-run (quotes inside words, wrappers, filters between curl and the shell, here-strings). A reader of the report could take "no command findings" as proof of a clean Mac.
   - Fix: each form found was added with a test and a timing check, and the README's Limits section now says the command checks match patterns and a shell can spell a command in more ways than they cover.
6. Secret redaction was checked on made-up lines only.
   - Why: Explain sends finding text to an AI service; too narrow a rule leaks a credential, too wide a rule removes CVE text the model needs.
   - Fix: every rule has a test both ways, and the new rules were run over a sample of the real CVE descriptions in the local database and compared with the rules before security sweep 9: on every seventh description in the local database (about 47,500), the rules before sweep 9 change 38 and the current ones 40. The two new ones remove the value of `&password=` and `hmac_key=` in example code inside the description, which is the side to err on. The 38 are the same in both.
7. The midpoint mural called Stage 3 done before its readability sweeps had finished.
   - Why: the mural is the record a reader checks first.
   - Fix: readability finished at its 10-sweep cap afterwards (Stage 3 details); the final mural gives the true order, and the midpoint mural is kept as written as a dated record.

## Held for approval
All three were approved by the owner on 2026-12-08 and are done below.

## Approved after the audit
1. Keychain (M3). `ai.protect_key` now runs `security -i` and sends the `add-generic-password` command on stdin, so the key never appears in a process's arguments. Service, account and key go in double quotes with `\` and `"` escaped. A key with anything outside printable ASCII (a newline, which would end the command, or an accented letter, which `find-generic-password -w` prints back as hex) is refused with a message. Checked against the real login keychain under a dummy service name: three keys with spaces, quotes and backslashes stored and read back equal, the three bad ones refused, and the dummy item deleted afterwards. Test `test_key_goes_to_security_on_stdin` checks the arguments and the exact stdin bytes.
2. AI key and address. The settings file now records `key_url`, the address a key was saved for. When the address in the window no longer matches and the key field still holds the saved key, that key is dropped from the field and the keychain, and the status bar asks for the key for the new address; a key typed after the change is saved for the new address. A settings file edited so that the two differ never loads the key. Settings saved before this change take the address they hold. `OpenAIStyleClient` refuses a key over `http://` to anything but 127.0.0.1, localhost or [::1]; redirects from https to http were already refused. Tests `test_saved_key_is_bound_to_its_address`, `test_key_needs_https_off_this_mac`.
3. Push. The audit commits and these were pushed to `main` on GitHub.
4. First CI run. It passed on 3.14 and failed on 3.9: one padded input in `test_suspicious_commands` (`'curl |\n' * 50000`, 350,000 characters) took 0.88 s against a 0.5 s limit. Every padded input doubles in time when doubled, so the checks are linear and the runner is slower than this Mac (0.36 s here on 3.9). The limit is 2 s now; a quadratic pattern on these inputs takes minutes, so the test still catches one.

## Blocked (with reason)
None. Every item was fixed, left as is with a reason in its sweep notes, or held above.
