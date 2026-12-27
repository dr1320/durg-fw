# os-durg-ai: DURG-FW AI assistant (0.4: phases 1–4, self-learned baseline, AI menu and intent check)

| Phase | What it does | Can it change anything? |
|---|---|---|
| 1. Alert triage | Groups and scores Suricata alerts; the model explains the top groups in plain English or Hindi | Proposes time-limited IP blocks (Suggest mode) |
| 2. Anomaly detection | Detects beaconing, unusual uploads, DNS tunnelling, scans and sweeps, and new JA4 fingerprints. A **self-learned baseline model** (30 days of normal traffic, kept current against concept drift) scores per-host behaviour | Only beaconing can propose blocking the **external** destination |
| 3. Rule assistant | Turns a plain-language request into a schema-constrained draft, checks it with a strict validator, and creates the rule **disabled** on approval | Creates disabled rules only |
| 4. Config audit | Runs about 24 checks of `config.xml` against the DURG-FW baseline every night. Findings resolve themselves once fixed | Read-only |

## Design rules

1. **The model explains; it never decides.** An action can come only from:
   - deterministic, tested code (triage and anomaly scoring),
   - the rule validator (`rules.py`), applied to a draft the model produced under a JSON schema,
   - a signed remote bundle.

   Free model text only ever goes into the `explanation` field.
2. **Nothing changes without approval.** `suggestions.py approve` is the only code that changes the firewall. Before applying, it re-validates the action against the configuration *as it is at that moment*: Mode = Suggest, protected networks, limits, and the interfaces and aliases that currently exist. Approvals and rejections are logged to `auth`, which the kit forwards to your TLS collector.
3. **Approval is a separate privilege.** `page-services-durgai` gives read-only access; `page-services-durgai-admin` adds settings, drafts, audits and approvals.
4. **Only three action types exist, all bounded.**
   - `block_ip` puts an address in a pf table for 1–720 hours. It never blocks "Never block" networks or special-purpose addresses, and the number of active blocks is capped.
   - `create_rule` creates a single **disabled** rule, labelled `DURG AI draft: …`, which an administrator enables in Firewall: Rules.
   - `promote_model` makes a shadow-tested, canary-checked challenger the baseline model. This only changes what is detected, never traffic.
5. **All untrusted text is shown as text.** Signature names, DNS names, SNI, User-Agents and model output are cleaned. The GUI shows them with `.text()` or escapes them, never as HTML.
6. **Prompt injection is contained.** Attacker-influenced data is placed inside `<data>` tags with any `<` and `>` replaced, and the model is told to treat it as data. Even if an injection works, the most it can change is an explanation, because the model's output never carries actions.

## Phase 2: anomaly detection

Sources: Suricata eve `flow`, `dns` and `tls` events. Turn on flow and DNS logging in Services: Intrusion Detection. JA4 comes from the kit's `SURICATA_JA4=1`. **Internal** means inside the "Never block" networks. Hosts and domains on the ignore lists are not analysed.

| Detector | Logic | Default threshold |
|---|---|---|
| beacon | An internal host makes ≥ 12 connections to one external destination and port within 6 hours, and the gaps between connections are regular (1.4826·MAD/median ≤ 10 %), with a median gap of 10 s to 1 h. DNS and NTP are skipped | Score ≥ 85 in Suggest mode proposes blocking the destination |
| exfil | Today's upload from a host compared with its own **sliding** 30-day daily baseline (log scale), floored at the 120-day median so a slow drip can't raise the bar. Flagged days are excluded | z ≥ 3 and ≥ 500 MB |
| dns | Within 1 hour, names under one domain are unique, long and high-entropy | ≥ 60 names, length ≥ 30, entropy ≥ 3.6 bits |
| scan | Within 15 minutes, an internal host contacts many internal hosts, or many ports on one host | 64 hosts / 100 ports |
| ja4 | A TLS client fingerprint never seen before (reported only after the learning period) | — |
| model | Isolation Forest plus a robust z-score on the 15 per-host features in `features.py`. Self-learned (below) or a signed pack | Learned thresholds (sensitivity quantile) |

Data is kept in `/var/db/durg-ai/anomaly.db` (SQLite). Old data is pruned: pairs after 6 hours, DNS after 1 hour, scan data after 15 minutes, daily totals after 120 days.

### Self-learned baseline and concept drift (`baseline.py`, default)

The unit learns what "normal" means **for itself** and keeps that knowledge current. All of this runs on the box in pure Python; no data leaves it.

| Stage | What happens | Default |
|---|---|---|
| **Learn** | Each anomaly run stores one feature vector per internal host in a day-stratified reservoir (`baseline/samples.db`, ≤ 5,000 per day). Hosts in a pending or approved finding are stored as *flagged* and never trained on | — |
| **Train** | Once `baseline_days` of clean data exist, an Isolation Forest is trained on the unit. The top 1 % is trimmed and the forest re-fit. A robust z-score companion (median/MAD per continuous feature) is added, because a forest over many features can miss a vector that is extreme in only one or two of them (tested: an exfil-shaped vector scored 0.50). Both thresholds are learned quantiles of the model's own training data and share the alert budget | 30 days, sensitivity "normal" ≈ 0.5 % |
| **Store** | Saved as `baseline/vN.json`, pinned by sha256 in `registry.json`. Each training and promotion is logged with the hash to `auth`, which reaches the TLS collector. A tampered file is ignored. The last 5 versions are kept | — |
| **Detect drift** | Daily (04:23): PSI of each behaviour feature over the last 7 days against the training distribution, plus the live alert rate against the expected rate | PSI > 0.25 or alerts > 3× counts as significant |
| **Adapt** | A *challenger* is trained on the latest sliding window. **Gradual drift** triggers a scheduled retrain; **sudden drift** triggers an early retrain, at most once every 2 days | every 7 days |
| **Shadow test** | The challenger scores the same live traffic as the champion without raising findings | 3 days, ≥ 500 vectors |
| **Promote** | The challenger takes over only if (a) its live alert rate is sane (not > 3× the budget or 1.5× the champion, and not close to blind), and (b) it still flags the **canaries**: vectors of incidents an administrator approved. Promotion is automatic or needs approval (a `model_update` suggestion) | auto |
| **Sustained drift** | Significant drift on 3 consecutive days raises a finding: "Network behaviour has shifted". Planned change: Re-baseline. Unplanned: investigate before it becomes the baseline | — |
| **Planned change** | **Re-baseline** restarts the training window. The current model keeps working until 7 days of new traffic exist | button |
| **Recovery** | **Roll back model** returns to the previous version | button |

**Poisoning guards.** An attacker who behaves quietly for weeks could try to teach the model that the attack is normal. The defences:

- flagged hosts are excluded from training;
- no single host may provide more than 20 % of the training rows;
- each day contributes equally, so a noisy day can't dominate;
- the most anomalous 1 % is trimmed before the final fit;
- the **canary check** is the key defence. A challenger that stops flagging approved incidents is rejected, with "possible poisoning or drift towards attack behaviour". This is tested: 7 days of unflagged exfil-like traffic produced a challenger, and it was refused.

The deterministic exfil detector also has a floor: its sliding 30-day baseline can never sit above the long-term (120-day) median, so a slow drip can't raise the bar.

**Feedback.** Rejecting a model finding marks it as a false positive. That host's behaviour is then *included* in the next training, so the model learns it. Approving a finding makes its vector a canary, so future models must keep flagging it.

**Time awareness.** Features v2 adds hour of day (sin/cos) and weekend, so 03:00 Sunday traffic is judged against the 03:00 Sunday baseline. PSI ignores the clock features.

**Measured off-box:**
- training on 29,700 rows: 8.8 s, giving a 346 KB model;
- drift check over 7,000 rows: 0.9 s;
- false positives on 20,000 fresh normal vectors: 0.34 % (budget 0.5 %).

### Signed scorer pack (alternative)

Set **Behaviour model** to *Signed scorer pack* to use a model trained offline instead:

1. Turn on *Collect feature vectors* and collect normal traffic.
2. Train: `python3 tools/train-anomaly.py --out scorer.json features-*.csv`.
3. Pack it: `sh tools/make-model-pack.sh -t scorer -k model-signing.key -n iforest -v 2026.11 -o scorer.tar scorer.json`.
4. Load it on the unit: `configctl durgai model load /var/db/durg-ai/incoming/scorer.tar`.

Scores match scikit-learn's to within 1e-6 (tested). Packs trained on features v1 (0.2) are refused, because the feature list changed: retrain them.

## Phase 3: rule assistant

Services: DURG AI: Rule assistant works like this:

1. You type a request, for example "block the guest VLAN from reaching the LAN".
2. The model receives your interface keys and descriptions plus your alias names. Its output is constrained to `rules.LLM_SCHEMA` (llama.cpp `response_format`).
3. `rules.validate_rule()` checks every field:
   - action, direction, IP version and protocol come from closed lists;
   - the interface must exist and be enabled;
   - networks must be `any`, an interface, `<interface>ip`, an **existing** alias, or an address or CIDR;
   - ports must be a number, a range or an alias, and only with TCP and/or UDP;
   - the description must follow the kit's no-`<>` rule.
4. You get a table of the rule, any warnings (for example "allows any internet source", "may expose management ports" or "logging off") and any questions the model raised. Click **Create disabled rule**.
5. `rule_create.php` adds the rule to the MVC filter model, disabled and with the model's own validation, then saves. The filter is not reloaded. You enable the rule in Firewall: Rules.

Signed remote bundles can carry the same `create_rule` drafts. They go through the same validator.

### Intent check and accuracy test (0.4)

A small model gets some requests wrong in ways the wording settles. `rules.apply_intent()` runs between
the model and the validator and corrects only those fields, listing each correction as a note:

| Wording in the request | Correction |
|---|---|
| allow / permit / let (and no block word) | action pass; block / deny / must not / do not allow: action block |
| a named service (DNS, HTTPS, SSH, RDP, NTP, SMB, ...) and no explicit port | its standard port and protocol |
| "port N" or "ports N-M" | that destination port |
| ping / ICMP | protocol ICMP |
| web GUI, admin page | destination = the firewall's address on that interface, port = the GUI port in config.xml |
| "reach the firewall" | destination = the firewall's address on that interface |
| an address or network | put into source or destination ("from X", "to X") if that side was any or a whole interface network |
| "X only" on an allow rule | a second disabled draft below it that blocks the rest (`companion_block`) |

The validator still checks the result, so a correction can never produce a rule it would refuse.

`eval_rules.json` holds 103 requests with the expected fields, against a fixed test network
(lan, wan, opt1 GUEST, opt2 DMZ, three aliases). `eval_rules.py` runs them through the same path as the
GUI, stores nothing as a suggestion, and records two scores: model + intent check (what the
administrator sees) and model alone. Run it from AI › Overview (admin privilege) or
`configctl durgai assistant eval`; the result is in `/var/db/durg-ai/eval.json`.

## GUI (0.4)

- Top-level menu **AI**: Overview, Suggestions, Rule assistant, Settings (URLs unchanged).
- **AI › Overview**: state, model, suggestions by kind, baseline progress, last triage and audit, accuracy.
- `www/js/durgai_hooks.js`, loaded by the layout only while the plugin is installed (kit edit), adds
  **Explain with AI** to the IDS alert details (`explain.py`, read-only, view privilege) and
  **Draft rule with AI** to Firewall › Rules. Buttons appear only when the user may use the AI API.

## Phase 4: configuration audit

The audit runs nightly at 03:41, or on demand with **Run audit now** on the Suggestions page. Every check reports nothing if the element it reads is missing, so a different core version does not produce false findings. Rejecting a finding records that you accept the risk; a fixed finding resolves itself and reopens if the problem comes back.

| Check | Severity | Reads |
|---|---|---|
| SSH root login / password login / all interfaces | 1 / 2 / 3 | `system/ssh/*` |
| GUI over HTTP, session timeout, DNS-rebind check, HTTP_REFERER check | 1 / 3 / 3 / 3 | `system/webgui/*` |
| Console menu not password protected | 3 | `system/disableconsolemenu` |
| No TOTP server, or TOTP not used by the GUI (CERT-In 5.6.5) | 2 | `system/authserver`, `system/webgui/authmode` |
| Default password still set (opnsense, drdo, `/usr/local/etc/durgai/default-passwords`) | 1 | `pwcheck.php` (password_verify; prints names only) |
| API-key user without expiry, or in the admins group; more than 3 admins | 2 / 3 | `system/user`, `system/group` |
| No remote syslog, or syslog without TLS | 2 / 3 | `OPNsense/Syslog/destinations` |
| NTP from public pools | 3 | `system/timeservers` |
| IDS off / alert-only | 2 / 3 | `OPNsense/IDS/general` |
| SNMP community "public" | 2 | `snmpd`, `OPNsense/netsnmp` |
| WAN any→any pass, WAN management ports open, unlogged WAN pass rules, > 25 disabled rules | 1 / 1 / 3 / 4 | legacy `filter/rule` and MVC `OPNsense/Firewall/Filter/rules` |
| Port forward of 22/23/139/445/1433/3306/3389/5432/5900 from any source | 2 | `nat/rule` |
| DURG AI block alias missing or not used by a block rule | 3 | aliases and rules |

## Layout

```
security/durg-ai/src/opnsense/scripts/durgai/
  durgai_common.py   config, store, eve reader, config.xml, action validation
  llm.py             local (unix socket) / remote (mTLS) model client, prompts
  triage.py          phase 1
  anomaly.py         phase 2   features.py  iforest.py (score + on-box fit)
  baseline.py        self-learned baseline: samples, training, registry, drift, shadow, promotion
  rule_assistant.py  phase 3   rules.py (validator + intent check)  rule_create.php
  eval_rules.py      accuracy test   eval_rules.json (103 requests)
  explain.py         "Explain with AI" for one IDS alert
  audit.py           phase 4   pwcheck.php
  suggestions.py     list / approve / reject / sync - the only code that changes anything
  fetch_remote.py    signed bundles from the DURG AI server
  service.sh, model_pack.sh   jail and signed model/scorer packs
tools/   make-model-pack.sh (-t gguf|scorer), train-anomaly.py, sign-bundle.sh
kit/     ai-assist.sh, durg-fw.conf.ai-assist
tests/   python3 -m unittest discover -s tests    (86 tests)
```

The local jail, model packs and remote bundles work as in 0.1. Model packs now carry a `type=` line, and 0.1 packs still load as `gguf`.

Configd commands for the baseline: `configctl durgai baseline status | maintain | rebaseline <user> | rollback <user>`.

## Commissioning

1. **Build:** set `AI_ASSIST=1` and `AI_MODEL_SIGNING_PUBKEY` in the kit. Build with `PACKAGES_SOURCE=build` so llama-cpp gets into your mirror.
2. **Block rule:** create the alias `durg_ai_block` (type External (advanced)) and an enabled block rule on WAN that uses it. The audit reminds you if it's missing.
3. **Load packs:** load the language-model pack. A scorer pack is needed only if you choose *Signed scorer pack*; by default the unit learns its own.
4. **Settings:** dedicate cores, and keep Mode = View only for 2–4 weeks. Enable anomaly detection and leave the nightly audit on:
   - the deterministic detectors learn for 7 days;
   - the behaviour model learns for 30 days, and the Suggestions page shows "Baseline: n/30 days learned".
5. **Add ignore entries:** add your scanners, NTP, update, backup and syslog servers, and your own domains, to the anomaly ignore lists.
6. **Switch to Suggest:** once you have reviewed the false positives, switch to Suggest.

## Check on FreeBSD 15.1 / OPNsense 26.7.4 before fielding

These parts have been linted and unit-tested off-box but have not run on a unit:

- **llama-cpp:** the package name, `llama-server --host <path>.sock`, `--no-webui`, and `response_format: {type: json_object, schema}` (rule assistant).
- **Jail:** libraries loading from read-only `/usr/local/lib`, `cpuset -j`, and enforcement of `rctl vmemoryuse` on an mmapped model.
- **OPNsense APIs:**
  - in the plugin: `searchRecordsetBase`, `BaseTableWidget`, the `*_cron` / `*_syslog` hooks and the Jinja `tojson` filter;
  - in the PHP scripts: `script/load_phalcon.php`;
  - for rule creation: the field names of `OPNsense\Firewall\Filter` (`rule_create.php`).
- **Audit paths:** the `config.xml` paths in the audit table above.
- **Suricata eve:** that 8.x emits `tls.ja4` and the dns v3 `queries[]`, and how many flow events your unit produces. Benchmark: 150k events took about 12 s on one core here. Raise the interval or lower *Events read per run* if a run approaches the interval.
- **Under load:** tokens per second, IPS throughput and anomaly-run time together on an R470 / DL360.
- **Baseline storage:** `/var/db/durg-ai/baseline` holds about 150k vectors (tens of MB) plus up to 5 models of about 350 KB each. It needs a persistent `/var` (no RAM disk), and the files contain internal IPs, so handle them like logs.
