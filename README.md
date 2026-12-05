# detlab

**A Windows detection-engineering lab.** It runs benign simulations of ATT&CK techniques on a real
machine, captures the telemetry they produce **without admin rights and without Sysmon**, evaluates
Sigma rules against it with a **Sigma engine written from scratch**, and reports which techniques the
rules catch, which spellings of each technique slip past, and which rules fire on normal admin work.

![CI](https://github.com/chasebuilds/detlab/actions/workflows/ci.yml/badge.svg)

![detlab report: overview, coverage matrix, rule quality, gaps](docs/img/demo.gif)

## Results from the committed sample run

One live run on Windows 11 (build 26200), standard user, no Sysmon, Microsoft Defender on.
Raw data, report and ATT&CK Navigator layer are in [`examples/sample-run/`](examples/sample-run/);
open [`report.html`](examples/sample-run/report.html) in a browser, or view the
[hosted report](https://chasebuilds.github.io/detlab/) and the
[coverage layer in ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/#layerURL=https%3A%2F%2Fchasebuilds.github.io%2Fdetlab%2Fnavigator_layer.json)
(both built by the Pages workflow from the committed sample run).
Every number below except wall time is asserted by [`tests/test_sample_run.py`](tests/test_sample_run.py).

| Measure | Result |
|---|---|
| ATT&CK techniques simulated | 27 (64 attack variants) |
| Techniques fully covered / partial / gap | 21 / 4 / 2 |
| Attack variants detected | 58 of 64 |
| Benign admin commands that raised an alert | 3 of 18 (3 noisy rules) |
| Processes traced / partial captures | 176 / 0 |
| Wall time for all 82 variants | 66 s (51 s of it one `tasklist /v`, which waits on window titles) |

What the run shows (each point is a test in `test_sample_run.py`):

- **Rule drafts, measured.** Three versions of an encoded-PowerShell rule. The naive one (`-EncodedCommand`)
  catches 1 of 5 spellings. The broad one (`' -en'` prefix, any dash) catches all 5 but also fires on a
  plain `Get-Content -Encoding UTF8`. The final regex catches all 5 with no false positive.
- **Layered telemetry matters.** A Run-key rule that reads `reg.exe` command lines misses the same
  persistence written by PowerShell; the registry-event rule sees all three variants. The same holds
  for alternate data streams: one rule on stream events (Sysmon event 15) catches the `cmd` and the
  PowerShell writes alike, and stays quiet on the Mark of the Web stream a browser would add.
- **cmd.exe strips the tricks.** `who^ami`, `%v:~1,6%` and `w"h"oami` all start a plain
  `whoami.exe`, so the image rule still fires; the obfuscation itself is only visible on the parent
  `cmd.exe` command line, where a separate rule catches all three.
- **Names lie, PE resources don't.** `whoami.exe` copied to `svchost.exe` and to `notmal.exe`: the
  name-based rule catches one copy, the `OriginalFileName` (fieldref) rule catches both. Likewise a
  `.vbs` extension rule misses a script run with `//E:vbscript`, and an `icacls` rule has to know
  that `*S-1-1-0` is Everyone.
- **Discovery is noisy.** `tasklist` and `reg add` rules fire on everyday baseline commands. Rules
  written to leave admin work alone (service enumeration skips `sc query Spooler`, share listing skips
  `net config`) stay quiet on it.
- **PowerShell was the blind spot, until it was measured.** The rules for `sc`, `netstat`, `net` and
  `tzutil` caught none of the five cmdlet variants (`Get-Service`, `Get-NetTCPConnection`,
  `Get-LocalGroupMember`, `Get-TimeZone`, `Win32_Share`). One rule written for those cmdlets, after
  the first score, catches all five with no false positive.
- **Gaps are explicit.** `route print`, `net1 localgroup`, `cmd /c ver`, `dir /s`, `del` and `chcp`
  are simulated and no rule catches them. One rule (shadow-copy deletion) has no
  simulation behind it and is reported as untested.

## Why this is hard (and how it is solved)

**1. Telemetry without admin or Sysmon.** Sysmon and ETW kernel providers need administrator rights.
detlab instead starts each simulation *suspended* inside a fresh Win32 **Job Object** bound to an I/O
completion port, then resumes it. The kernel posts `JOB_OBJECT_MSG_NEW_PROCESS` for every process the
simulation creates at any depth, and a listener thread opens each one immediately to read its image
path, command line (`NtQueryInformationProcess` class 60), parent PID, user, integrity level and the
PE version resource (`OriginalFileName`, read language-neutral so values match Sysmon's).
All through `ctypes`, no compiled extension.

Because only the simulation's own processes are in the job, **every event is labelled with the
simulation and variant that produced it**. That label is the ground truth the scoring needs, with no
time-window guessing. `KILL_ON_JOB_CLOSE` guarantees nothing a simulation starts outlives the run.

The design has a known race: a child that exits before the listener opens it loses its command line.
Those captures are kept and marked `partial`, never dropped, and the report shows the rate.
Measured with [`scripts/measure_capture.py`](scripts/measure_capture.py): **1,200 of 1,200**
short-lived children captured in full (`whoami`, `hostname`, `cmd /c ver` run back to back, plus a
concurrent `start /b` burst), result in [`docs/capture_benchmark.json`](docs/capture_benchmark.json).
A live test asserts at least 90% on every CI run.

**2. A Sigma engine from scratch** ([`detlab/sigma/`](detlab/sigma/)). Rules compile once into
closures: values become one regular expression each (wildcards, escapes, windash character classes,
precomputed base64 variants), and conditions go through a recursive-descent parser with correct
`not` > `and` > `or` precedence and `1 of` / `all of` / `N of` quantifiers. The condition parser is
**differentially tested** against Python's own boolean evaluation on 1,000 random expressions (400 of them unparenthesised chains, to exercise precedence).

| Supported | Not supported (reported as an error, never silently ignored) |
|---|---|
| `contains` `startswith` `endswith` `all` `cased` | modifier chains the engine cannot apply in full (`re\|base64`, `contains\|re`, `cidr\|contains`) |
| `re` with `i` `m` `s` | aggregations (`\| count() by ...`) |
| `base64` `base64offset` `wide`/`utf16le` `utf16be` `utf16` | correlation rules, `timeframe` (warned) |
| `windash` `cidr` `exists` `fieldref` `lt` `lte` `gt` `gte` | Sigma filters (meta rules) |
| `neq` (negates the whole item, also with `fieldref`) | multi-document rule collections |
| `minute` `hour` `day` `week` `month` `year` on timestamps | `all` on a single value (the spec forbids it) |
| `expand` with `%placeholder%` values from `--placeholders file.yml` | |
| keywords, `null`, value lists, lists of maps, condition lists | |
| `and` `or` `not` `( )` `1 of` `all of` `N of` `them` | |

**3. Scoring that a detection engineer would trust.** Each technique runs as several *variants*
(other flags, other dash characters, other binaries, other tools) so a rule's brittleness is
measured rather than assumed. A benign baseline of 18 everyday admin commands, several chosen to look
like attacks, measures false positives. Per rule: variant recall over its own tagged techniques and
precision against the baseline. Per technique: covered (every variant fired at least one rule), partial or gap. A variant counts as detected when *any* rule fires on it, not only rules tagged with its technique; in the sample run no variant is caught only by a rule tagged for another technique. Output: a frosted-glass HTML
report, `scorecard.json`, and an ATT&CK Navigator layer.

## Architecture

```mermaid
flowchart LR
    C[simulations/catalog.yml<br/>28 sims, 82 variants] --> R[runner]
    R -->|CreateProcess suspended<br/>+ AssignProcessToJobObject| J[Job Object<br/>KILL_ON_JOB_CLOSE]
    J -->|JOB_OBJECT_MSG_NEW_PROCESS<br/>via I/O completion port| T[listener thread<br/>image, cmdline, parent,<br/>user, integrity, PE version]
    R --> S[file + HKCU registry<br/>snapshots before/after]
    T --> E[(events.jsonl<br/>Sysmon-shaped, labelled,<br/>redacted)]
    S --> E
    X[wevtutil XML from a<br/>real Sysmon host] -.->|ingest-sysmon| E
    Y[rules/*.yml<br/>33 Sigma rules] --> G[Sigma engine<br/>parse + compile]
    E --> SC[scoring<br/>variants x rules]
    G --> SC
    SC --> H[report.html]
    SC --> N[navigator_layer.json]
    SC --> K[scorecard.json]
```

Events use Sysmon field names and logsource categories (`process_creation` = event ID 1,
`file_event` = 11, `registry_set` = 13), so Sigma rules written for Sysmon load and run unchanged;
they can only match on the fields the collector records (listed under Limits).
On a machine that does run Sysmon, `detlab ingest-sysmon` converts a `wevtutil` XML export into the
same format.

## Quick start

Windows 10/11 and Python 3.11+ for live runs; any OS for replay and tests.

The only dependency is PyYAML. From the repository root:

```powershell
py -m pip install PyYAML
py -m detlab run --out runs/mine        # ~30 s, standard user is enough
start runs/mine/report.html
```

```powershell
py -m detlab score examples/sample-run --min-variant-recall 0.8   # replay, any OS; exits 1 below the gate
py -m detlab lint --strict                                        # compile + spec checks (status, dates, ids, tags, file names)
py -m detlab run --only ps-encoded,run-key                        # a subset of simulations
py -m detlab cleanup --strict                                     # remove leftovers; exit 1 if there were any
py -m unittest discover -s tests -t .                             # 110 tests
```

Add a rule by dropping a Sigma YAML file in `rules/`; add a technique by adding a simulation with
its variants to `simulations/catalog.yml`. The next run scores both.

## Threat model

**The lab itself must be safe to run on a personal machine.**

- Simulations are benign by construction: they read local system information, encode or decode text,
  or write a harmless registry value or file. No network access beyond `127.0.0.1`, no downloads, no
  code from outside Windows, no admin. A test parses every rendered command line and fails if one
  contains a URL, a UNC path, a download primitive or a non-loopback IP.
- Prepare and cleanup actions run in Python, outside the traced job. File actions are confined to the
  lab folder (path traversal is rejected); registry deletes are limited to an allowlist (the
  `DetlabCanary` Run/RunOnce values and `HKCU\Software\detlab`). Cleanup runs after every variant,
  at the start and end of every run, and on demand with `detlab cleanup`.
- A Run-key value written by a simulation points to `cmd.exe /c exit`, so even if cleanup never ran,
  the next logon would start a process that exits immediately.
- Every job is created with `KILL_ON_JOB_CLOSE` and a timeout, so a hung simulation cannot outlive
  the run.
- Datasets are redacted by default before they are written: user name, computer and domain name, user
  SID and profile path are replaced with placeholders (`--no-redact` turns this off for local use).

**What the collector is, and is not.** It is a test harness, not an EDR. It sees only processes the
lab starts, so it says nothing about other activity on the host, and a real adversary would never run
inside its job. The labels are trustworthy because the lab controls what runs, which is exactly the
property a detection test needs and an EDR cannot have.

## Limits

- Fields recorded: Sysmon event 1 fields (image, command line, parent image and command line, user,
  integrity level, hashes, version-resource fields), 11 and 15 (`TargetFilename`, with `path:stream` for named streams), 12/13 (`TargetObject`,
  `Details`, `EventType`). Not recorded: `LogonId`, `TerminalSessionId`, and anything network-related.
- Process telemetry comes from the job tracer; file and registry events come from before/after
  snapshots of the lab folder and a few HKCU keys. Snapshot events cannot name the process that made
  the change (`Image` is null) and miss changes outside the watched locations.
- No network, DNS, image-load or named-pipe events, so rules for those categories cannot be scored here.
- `CurrentDirectory` is recorded only for the root process of each step.
- Base64 matching is case-insensitive, like the default in most SIEM backends, which is slightly
  looser than a byte-exact comparison.
- ATT&CK names and tactics are a hand-maintained table (tactic labels as of ATT&CK v16).
- The sample run is one run on one machine. Detection results depend on the Windows build (for
  example a different `OriginalFileName`).
- Microsoft Defender on the development machine blocked one *benchmark* command line before it ran
  (a 30-way `start /b whoami` burst, flagged `Trojan:Win32/Commando.C!ml`). The benchmark uses
  `hostname` for its concurrent burst for that reason. No catalog simulation was blocked.
- CI runs the tests on Ubuntu and Windows (Python 3.11 and 3.14), lints every rule, replays the
  sample run against an 80% detection gate, then runs every simulation live on a Windows runner and
  fails if anything is left behind. That run's report and ATT&CK Navigator layer are kept as build
  artifacts. The live run is not compared number for number with the sample: hosted runners differ.
- The engine has not been run against the full SigmaHQ rule corpus.

## Project layout

```
detlab/sigma/        values.py (modifiers), condition.py (parser), rule.py (loader + compiler)
detlab/collector/    win32.py (ctypes), jobtrace.py, snapshots.py, sysmon_xml.py
detlab/              catalog.py, actions.py, runner.py, scoring.py, redact.py, attack.py, cli.py
detlab/report/       template.html (glass UI) + builder
rules/               33 Sigma rules, by tactic
simulations/         catalog.yml
examples/sample-run/ events.jsonl, manifest.json, scorecard.json, navigator_layer.json, report.html
scripts/             measure_capture.py, make_demo_gif.py, publish.ps1
tests/               110 unittest tests (live Windows collector tests skip on other OSes)
```

## Used by

- [sigma-forge](https://github.com/chasebuilds/sigma-forge): Sigma rule lint, per-rule tests and ATT&CK coverage diff, built on detlab's rule engine.

## Related projects

- [win-baseline](https://github.com/chasebuilds/win-baseline): compares exported Windows security, audit and GPO settings against a baseline.

## License

MIT. Rules in `rules/` are original to this project.
