# Detection Lab

A personal detection engineering repository containing Sigma-based detection rules validated against real attack simulation telemetry. Each rule is paired with a lab writeup documenting the technique, execution method, observed telemetry, and detection logic.

**Focus areas:** Credential Access · Privilege Escalation · Persistence · Defense Evasion  
**Platform:** Windows  
**Validation method:** Attack emulation (Atomic Red Team or PowerShell) → Sysmon telemetry → Splunk analysis

---

## Lab Environment

| Component | Details |
|---|---|
| Victim Host | Windows 10 VM |
| Logging | Sysmon (process creation, registry, network) |
| Ingestion | Splunk Universal Forwarder → Splunk (Ubuntu indexer) |
| Attack Simulation | Atomic Red Team, plus hand-written PowerShell for the Fodhelper and encoded Run key tests |
| Rule Format | Sigma, with the SPL searches used for validation in each write-up |

---

## Detections

| Technique | MITRE ID | Platform | Sigma Rule | Writeup | Status |
|---|---|---|---|---|---|
| LSASS Memory Dump via Comsvcs (LotL) | T1003.001 | Windows | [🔗](rules/windows/credential_access/lsass_memory_dump_comsvcs.yml) | [🔗](writeups/T1003.001_lsass-memory-dump.md) | ✅ Lab Validated |
| UAC Bypass via Fodhelper Registry Hijack (Staging) | T1548.002 | Windows | [🔗](rules/windows/privilege_escalation/uac_bypass_fodhelper_registry_staging.yml) | [🔗](writeups/T1548.002_uac-bypass-fodhelper.md) | ✅ Lab Validated |
| UAC Bypass via Fodhelper Registry Hijack (Execution) | T1548.002 | Windows | [🔗](rules/windows/privilege_escalation/uac_bypass_fodhelper_execution.yml) | [🔗](writeups/T1548.002_uac-bypass-fodhelper.md) | ✅ Lab Validated |
| Suspicious Process Writing to Registry Run Key | T1547.001 | Windows | [🔗](rules/windows/persistence/registry_run_key_persistence.yml) | [🔗](writeups/T1547.001_registry-run-key-persistence.md) | ✅ Lab Validated |
| Fileless Persistence via Encoded PowerShell in Run Key | T1547.001 / T1027 | Windows | [🔗](rules/windows/persistence/fileless_persistence_encoded_powershell_run_key.yml) | [🔗](writeups/T1547.001_registry-run-key-persistence.md) | ✅ Lab Validated |

---

## Repository Structure

```

detection-lab/
├── rules/                  # Sigma detection rules
│   └── windows/
│       ├── credential_access/
│       ├── persistence/
│       └── privilege_escalation/
└── writeups/               # Lab validation reports
    └── assets/             # Screenshots and evidence
```

---

## Detection Engineering Methodology

Each detection in this repository follows a consistent validation pipeline:

**1. Technique Research** — MITRE ATT&CK mapping, real-world threat actor usage, existing detection gaps.

**2. Attack Simulation** — Atomic Red Team or hand-written PowerShell against an isolated Windows VM with Sysmon instrumented logging.

**3. Telemetry Analysis** — Raw log review in Splunk to identify reliable behavioral indicators that distinguish malicious from benign activity.

**4. Sigma Rule Development** — Vendor-neutral rule authored in Sigma format targeting the highest-fidelity behavioral indicators observed in telemetry.

**5. Validation** — The behavior the rule targets is confirmed in Splunk with an SPL search against the lab telemetry, with screenshots in the write-up.

**6. Documentation** — Full writeup published covering technique overview, lab setup, execution, observed telemetry, detection logic, and false positive analysis.

---

## About

Security analyst with a background in threat hunting, SIEM engineering, and detection development. SC-200 certified. Building toward detection-as-code practices across Splunk and Microsoft Sentinel environments.

📍 Miami, FL · [LinkedIn](https://www.linkedin.com/in/johnmun6)

---

*Rules are provided for defensive and educational purposes. All attack simulations were conducted in an isolated home lab environment.*