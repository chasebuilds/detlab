# Changelog

## v0.1.0 (2026-12-04)

First release.

**Lab**
- 24 simulations, 71 variants: 54 attack variants across 23 ATT&CK techniques and 17 benign
  baseline commands. All run as a standard user, no Sysmon, no network beyond 127.0.0.1.
- Job Object collector (ctypes): every process a simulation starts is captured and labelled with the
  simulation and variant that started it. File and HKCU registry changes come from snapshots.
- Datasets are redacted by default (user, host, domain, SID, profile path).
- `detlab cleanup --strict` reports only real leftovers and exits 1 if there were any; CI uses it.

**Sigma engine**
- Modifiers: `contains` `startswith` `endswith` `all` `cased` `re` (`i` `m` `s`) `base64`
  `base64offset` `wide`/`utf16le` `utf16be` `utf16` `windash` `cidr` `exists` `fieldref`
  `lt` `lte` `gt` `gte` `neq` `minute` `hour` `day` `week` `month` `year` `expand`.
- `neq` negates the whole field item, as pySigma does, and works with `fieldref`.
- `expand` fills `%name%` placeholders from a YAML file passed with `--placeholders`; an unknown
  placeholder is an error.
- Modifier chains the engine cannot apply in full, aggregations, filters and correlation rules are
  refused with an error instead of being half applied.
- Condition parser differentially tested against Python on 1,000 random expressions.

**Rules and scoring**
- 28 rules. Sample run: 17 techniques covered, 4 partial, 2 gaps; 48 of 54 attack variants detected;
  3 of 17 benign commands alert.
- Scorecard JSON, ATT&CK Navigator layer and a self-contained HTML report.

**CI**
- Tests on Ubuntu and Windows with Python 3.11 and 3.14, strict lint, replay gate at 80% variant
  recall, and a live Windows run whose report and Navigator layer are uploaded as artifacts.
- A Pages workflow publishes the committed sample report.
