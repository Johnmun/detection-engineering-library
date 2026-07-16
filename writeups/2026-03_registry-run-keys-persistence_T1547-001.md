# Lab Entry: Persistence via Registry Run Keys (T1547.001) & Fileless Persistence via Obfuscated PowerShell (T1547.001 & T1027)

**MITRE Technique:** T1547.001
**Sigma Rules:**
- [registry_run_key_persistence.yml](../rules/windows/persistence/registry_run_key_persistence.yml)
- [fileless_persistence_encoded_powershell_run_key.yml](../rules/windows/persistence/fileless_persistence_encoded_powershell_run_key.yml)

**Date:** 2026-03
**Status:** Lab Validated ✅

---

## Executive Summary

- **Technique:** Boot or Logon Autostart Execution: Registry Run Keys
- **MITRE ATT&CK:** T1547.001
- **Hypothesis:** Adversaries will modify the `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` registry key to establish persistence, ensuring their malicious payload executes automatically every time the compromised user logs in.
- **Severity:** High (Allows attacker to survive system reboots and maintain a foothold).

---

## Test Case: Atomic Red Team Emulation

- **Objective:** Simulate an attacker using native Windows tools (LotL) to inject a malicious executable path into the startup registry.
- **Execution Command:** `Invoke-AtomicTest T1547.001 -TestNumbers 1`
- **Telemetry Source:** Windows Sysmon (Event Codes 12, 13, 14)
- **Initial Hunt Query (SPL):**

index=* sourcetype="sysmon" (EventCode=12 OR EventCode=13 OR EventCode=14)
"CurrentVersion\Run"
| table _time, ComputerName, EventCode, TargetObject, Details, Image

---

## Case A: Persistence via Registry Run Keys (T1547.001)

### Telemetry Analysis: Signal vs. Noise

The initial hunt query returned 5 distinct logs. Because the `Run` key is heavily utilized by the Windows operating system for legitimate background tasks, alert fatigue is a major risk.

Below is the chronological breakdown (Top to Bottom) of the captured telemetry, isolating the malicious intrusion from native OS noise.

### 🔴 Log 1: The Culprit (Validated Attack)

- **EventCode:** `13` (Registry Value Set)
- **Image:** `C:\WINDOWS\system32\reg.exe`
- **TargetObject:** `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Atomic Red Team`
- **Details:** `C:\Path\To\AtomicRedTeam.exe` (or similar payload path)
- **Analyst Breakdown:** TRUE POSITIVE. This is the smoking gun. The attacker used a Living-off-the-Land (LotL) binary, `reg.exe`, to explicitly write a new value into the Run key. The `Details` field reveals the exact path of the malware that will be executed upon the next user logon.

![Initial hunt query results showing 5 distinct logs](assets/registry_run_key_splunk.png)

### 🟢 Logs 2 - 5: The "Haystack" (False Positives / OS Noise)

The subsequent logs represent standard Windows behavior reacting to, or operating alongside, the registry modification.

- **Log 2 (Noise): * EventCode:** `12` (Registry Key Create/Delete)
  - **Image:** `msedge.exe`
  - **Analyst Breakdown:** Microsoft Edge verifying or managing its own legitimate auto-launch registry keys. Completely benign.
- **Log 3 (Noise): * EventCode:** `13` (Registry Value Set)
  - **Image:** `sihost.exe`
  - **Details:** `DWORD (0x00000001)`
  - **Analyst Breakdown:** The Windows Shell Infrastructure Host (`sihost.exe`) setting a background UI notification flag. Benign OS function.
- **Log 4 (Noise): * EventCode:** `13` (Registry Value Set)
  - **Image:** `msedge.exe`
  - **Details:** `"...msedge.exe" --no-startup-window --win-session-start`
  - **Analyst Breakdown:** Microsoft Edge writing its own persistence instructions to launch background updates silently when the user logs in.
- **Log 5 (Noise): * EventCode:** `12` (Registry Key Create/Delete)
  - **Image:** `sihost.exe`
  - **Analyst Breakdown:** Additional Shell Infrastructure background maintenance.

### Refined Detection Logic (Engineering the Alert)

Writing an alert for any change to the `Run` key will flood the SOC with false positives from applications like Microsoft Edge, Teams, and Slack.

To create a **High-Fidelity Alert**, the logic must filter out known-good paths and look for suspicious binaries (like command shells or registry editors) attempting to modify the key.

**Tuned SPL Alert:**

index=* sourcetype="sysmon" EventCode=13 "CurrentVersion\Run"
(Image="\reg.exe" OR Image="\powershell.exe" OR Image="*\cmd.exe")
| table _time, host, User, Image, TargetObject, Details

*Note: This refined query explicitly targets EventCode 13 (because the attacker has to "Set" the value to pass the payload) and isolates it to CLI tools frequently abused by threat actors.*

---

## Case B: Fileless Persistence via Obfuscated PowerShell (T1547.001 & T1027)

### Executive Summary

- **Primary Technique:** Boot or Logon Autostart Execution: Registry Run Keys (T1547.001)
- **Secondary Technique:** Obfuscated Files or Information (T1027)
- **Hypothesis:** Advanced threat actors will attempt to bypass file-based Antivirus by injecting Base64-encoded PowerShell payloads directly into registry run keys, masquerading as legitimate system services.
- **Severity:** Critical (Combines system persistence with AV evasion).

### Attack Emulation: The "SystemUpdateSVC" Stager

- **Objective:** Establish fileless persistence using a Living-off-the-Land (LotL) binary (`powershell.exe`) executing a memory-only payload upon user logon.
- **Execution Method:** Used native PowerShell to modify the `HKCU` Run key without touching disk-based executables.
- **Payload Injected:** ```powershell
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -WindowStyle Hidden -EncodedCommand UwB0AGEAcgB0AC0AUAByAG8AYwBlAHMAcwAgAGMAYQBsAGMALgBlAHgAZQA=

![PowerShell Set-ItemProperty command injecting Base64 payload into Run key](assets/fileless_powershell_injection.png)

*(Note: The Base64 string decodes to `Start-Process calc.exe` for safe lab validation.)*

### Telemetry Analysis (Sysmon Event ID 13)

Relying solely on Event ID 1 (Process Creation) may miss the persistence mechanism being established. Hunting Event ID 13 (Registry Value Set) reveals the exact moment the payload is staged.

- **EventCode:** `13` (Registry Value Set)
- **Image (The Actor):** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
  - *Analyst Note:* Unlike standard installations which might use `reg.exe` or an MSI installer, the use of PowerShell to modify Run keys is highly suspicious.
- **TargetObject (The Location):** `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SystemUpdateSVC`
  - *Analyst Note:* The attacker intentionally named the key `SystemUpdateSVC` to blend in with legitimate OS administrative noise.
- **Details (The Weapon):** `...powershell.exe -WindowStyle Hidden -EncodedCommand UwB0...`
  - *Analyst Note:* TRUE POSITIVE. The presence of `WindowStyle Hidden` and `EncodedCommand` confirms malicious intent. No legitimate user or standard application updates via hidden Base64 strings in the HKCU hive.

### Detection Engineering Logic

To detect this specific evasion technique without triggering false positives on normal registry activity, the SIEM query must target the command-line arguments within the registry `Details` field.

**Optimized SPL Query:**

index=* sourcetype="sysmon" EventCode=13 "CurrentVersion\Run"
| search Details="-EncodedCommand" OR Details="*-enc *" OR Details="*-e *"
| table _time, host, Image, TargetObject, Details

![Splunk search showing fileless persistence detection firing on EncodedCommand payload](assets/fileless_powershell_run_key_splunk_1.png)


![Splunk search showing fileless persistence detection firing on EncodedCommand payload](assets/fileless_powershell_run_key_splunk.png)

---

## Image/Target Object/Details

**1. Image (The "Who")**
The Image is the full path to the executable file (process) that initiated the action. In a SOC, this is the first thing we look at to determine if the activity is "normal" or "malicious."

- **In your lab:** The Image was `C:\Windows\System32\reg.exe`.

- **Why it matters:** If the Image is `msedge.exe` (Edge Browser), it's probably just an update. If the Image is `powershell.exe` or `cmd.exe` touching a sensitive area, your "threat hunter" Spidey-sense should tingle.

**2. TargetObject (The "Where")**
The TargetObject is the full path to the Registry Key or Registry Value that is being accessed, created, or modified. It tells you exactly which "folder" in the Windows brain is being poked.

- **In your lab:** The TargetObject was `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Atomic Red Team`.

- **Why it matters:** There are thousands of registry keys, but only a few dozen are "High Value Targets" for hackers (like the Run keys for persistence or LSASS configurations).

**3. Details (The "What")**
The Details field is the most important for "High Fidelity" detection. It shows you the **actual data** that was written into that location.

- **In your lab:** The Details were `C:\Path\To\AtomicRedTeam.exe`.

- **Why it matters:** This is where the "Malicious Intent" lives. An attacker could name a registry key "Normal Windows Update" (TargetObject), but if the **Details** show it's launching `evil_script.ps1`, you've caught them red-handed.

### Quick Reference Table

| Field | Question it Answers | Example from your Lab |
|---|---|---|
| Image | Who did this? | `reg.exe` |
| TargetObject | Where did they go? | `...\CurrentVersion\Run\Atomic Red Team` |
| Details | What did they leave? | `C:\Path\To\AtomicRedTeam.exe` |