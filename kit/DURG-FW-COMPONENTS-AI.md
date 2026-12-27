# DURG-FW: components, rule library, AI assistant, Security report (kit .51, 4.0.22)

## Components chosen by the operator

Everything is installed on every unit. The operator decides what **runs**, so the hardware is never the
limit. A component that is off uses no memory and no CPU, and can be switched on later without a download.

| Component | Choices | Memory (measured on 4.0.21/4.0.22) |
|---|---|---|
| Intrusion detection (Suricata IDS/IPS) | Off · **Standard** (23 rule sets) · Full (every shipped set) | Standard about 3.6 GB; Full needs 16 GB or more |
| Layer 7 application detection | on / off (needs the IDS) | about 0.3 GB |
| Antivirus (ClamAV + c-icap for the web proxy) | on / off | about 1.3 GB |
| AI assistant | Off · Detectors (anomaly detection, configuration audit) · Detectors + language model | 0.3 GB · about 2.5 GB more with the model |

**Where to choose**
1. **Installer:** a new screen after the date and time step. Its defaults follow the installed memory:

   | Installed memory | Default choice |
   |---|---|
   | under 6 GB | everything off |
   | 6–14 GB | Standard IDS, applications, antivirus, AI detectors |
   | 14 GB or more | as above, plus the AI language model |

   If a choice needs more memory than the unit has, the installer warns. The choice is written to
   `/conf/durg-features.conf` and applied **once at first boot**, before the services start (hook
   `rc.syshook.d/early/30-durg-features`). It is then kept as `/conf/durg-features.applied`.
2. **Console:** option **15) Change components**, the same screens; applied at once.
3. **Command line:** `durg-features show` shows the current choice; for example
   `durg-features set ids=standard apps=1 av=0 ai=detect` applies one.
4. **Web GUI:** each component keeps its own page:
   - Services › Intrusion Detection (Enabled; rule sets);
   - Services › ClamAV;
   - Services › DURG AI (Enable; backend Local or None).

## Rule library (air-gapped units)

Every shipped rule file is also kept read-only in `/usr/local/share/durg/rules-library`.

- **Only enabled sets are loaded.** Suricata loads only the rule sets that are enabled
  (`installRules.py`, kit .51), so switching a set off really frees its memory.
- **Off never means deleted.** A set that is switched off is never deleted from disk (`rule-updater.py`,
  kit .51), and switching it on restores it from the library without a download.
- **Signature packs refresh the library.** A new signature pack (`sigload`) refreshes the library too.
- **Default pattern matcher is `ac-ks`.** Suricata defaults to `ac-ks` (IDS model default). With the full
  rule set, `ac` ran out of memory at 7 GB on 4.0.21; the kernel then also killed Unbound.

## Layer 7

DURG-FW's own application rules (`durg-appcontrol.rules`) cover 25 applications in 9 categories:
social, streaming, messaging, gaming, encrypted DNS, VPN services, file sharing, remote access and QUIC.
The OPNsense community application sets stay out, because they duplicated these alerts.

- **Per application:** DURG-CMS 3.0.0 sets each application to Alert, Block or Off
  (IDS page › Applications). Block drops the traffic once the IDS runs in IPS mode (Netmap or Divert).
- **Reporting:** the status summary and the reports count applications separately from threats.

## AI assistant (os-durg-ai 0.4)

**Installed, off.** The plugin is installed but switched off until it is chosen (installer, console
option 15, or AI › Settings). It provides:
- alert triage with plain-language explanations;
- anomaly detection with a self-learned baseline;
- a rule assistant (draft rules are always created disabled);
- a nightly configuration audit.

Nothing on the unit changes without an administrator's approval.

**Where it is in the GUI (0.4):**
- its own top-level menu **AI** (between Firewall and VPN): Overview, Suggestions, Rule assistant, Settings;
- **AI › Overview:** assistant state, model, suggestions waiting, baseline progress, last triage and audit,
  and the rule assistant's measured accuracy;
- **Explain with AI** in the Intrusion Detection alert details (read-only);
- **Draft rule with AI** on Firewall › Rules (opens the rule assistant);
- the dashboard widget (add "AI assistant" on the dashboard) shows suggestions, audit findings and baseline.

**Rule assistant checks (0.4):** after the model drafts a rule, a deterministic intent check corrects the
fields the request's wording settles (allow/block, named service and port, addresses, the web GUI) and
lists every correction. "Allow X only" gives two disabled rules: the allow rule and, below it, a rule that
blocks the rest. A fixed set of 103 test requests (`eval_rules.json`) measures the accuracy on the unit
(AI › Overview › Run test); it uses a fixed test network and changes nothing.

**Explain with AI (125):** besides the alert fields, the explanation gets the flow counters (direction,
bytes, packets) and the signature's own metadata read from the installed rule files (class type,
severity, confidence, MITRE tactic/technique, DURG category/app), and answers in three parts: what it
means, the assessment (attack, scan, policy event or harmless, with the reason) and what to check next.

**The language model is in the image.** It is a signed pack (from build 125):
- model: Microsoft Phi-3.5-mini-instruct (3.8B), Q4_K_M, GGUF, MIT licence. GGUF conversion
  bartowski/Phi-3.5-mini-instruct-GGUF, file SHA-256 e4165e3a71af97f1b4820da61079826d8752a2088e313af0c7d346796c38eff5;
- pack: `/usr/local/share/durgai/packs/phi-3.5-mini-instruct-q4_k_m.tar`, with its licence next to it;
- lab figures (VM, 2 dedicated cores): about 30-45 s per rule draft and per alert explanation, against
  about 11 s for the earlier Qwen2.5-1.5B pack; noticeably better reasoning (model alone 74 % vs 54 % on
  the rule test set); the image grows by about 1.3 GB (DVD ISO above 4.7 GB: use USB/VM or dual-layer DVD,
  or ship the pack on separate media and load it on AI: Settings);
- llama-server runs with `--no-jinja` (llama.cpp's built-in chat template): with the model's embedded
  Jinja template this llama.cpp build cannot combine the template with the JSON-schema grammar, so
  constrained rule drafts failed.
- Any signed pack can replace the model later without a rebuild (AI: Settings, or `model_pack.sh load`).

When the model is chosen, the pack is verified against the pinned public key
`/usr/local/etc/durgai/model-signing.pub` and loaded once (`model_pack.sh load`). The matching private
key stays on the build host (`/root/durg-keys/model-signing.key`). The model runs in `llama-server`
(`llama.cpp`, CPU only, no web UI), inside a jail with no network and a memory cap
(`kern.racct.enable=1`).

**Build settings** (`durg-fw.conf`):
`AI_ASSIST=1`, `AI_MODEL_SIGNING_PUBKEY=/root/durg-keys/model-signing.pub`,
`AI_MODEL_PACK=/root/durg-assets/ai/phi-3.5-mini-instruct-q4_k_m.tar` (plus `….LICENSE.txt`).

The build compiles `misc/ggml` (Vulkan off) and `misc/llama-cpp` (the npm web-UI steps removed,
`LLAMA_BUILD_UI=OFF`, `EXAMPLES` on for `llama-server`) into the packages set.

## Reporting › Security report (on the unit)

- **Contents:** the unit's own report for the last 24 hours, 7 days or 30 days. It covers IDS/IPS
  (alerts by severity, top signatures and sources), applications, antivirus, file integrity, failed
  logins, the AI assistant, the certificate and the disk.
- **Formats:** Print, and Save as CSV (formula-safe).
- **Access:** privilege `page-reporting-durg-security`. Backend:
  `configctl durgcms status report <days>` (`status-summary.php --days=N`, read only, not cached).

## Status summary for DURG-CMS (additions in 4.0.22)

The read-only summary (`api/durgcms/status/summary`) now also returns:
- `apps`: Layer 7 totals, blocked, top applications and categories;
- `ai`: installed, on, model, findings waiting, active blocks;
- `components`: the current choice.

Application detections are no longer counted as IDS threats.
