# Windows-Forensics-Investigating-Windows-Event-Logs-for-Security-Incidents
Windows-Forensics-Investigating Windows Event Logs for Security Incidents

 
![Windows Server](https://img.shields.io/badge/Platform-Windows%20Server%20%7C%20Windows%2011-0078D6?logo=windows)
![PowerShell](https://img.shields.io/badge/Shell-PowerShell%205.1%20%2F%207.x-5391FE?logo=powershell)
![Log Parser](https://img.shields.io/badge/Utility-Log%20Parser%202.2-5C2D91)
![Domain](https://img.shields.io/badge/Domain-DFIR%20%26%20SOC%20Operations-0F766E)
![License](https://img.shields.io/badge/License-MIT-green)

## Introduction

Windows Event Logs are a foundational telemetry source for Security Operations Center (SOC) analysts, system administrators, and incident responders. Every authentication attempt, privilege escalation, service change, and policy modification can leave an audit trail—provided auditing is enabled and logs are queried accurately.

This lab guides you through accessing, filtering, exporting, parsing, querying, and correlating Windows Security event logs to detect suspicious authentication patterns such as brute-force attempts, credential stuffing, and anomalous post-failure logins.

## Project Objectives and Learning Outcomes

- Navigate the Windows Event Log architecture and understand classic vs. modern (`EVTX`) channels.
- Filter and export targeted Security events (`4625` failed logons, `4624` successful logons, and `4672` special privileges) without altering live system state.
- Extract structured fields from `.evtx` files using Microsoft Log Parser 2.2 and PowerShell `Get-WinEvent`.
- Correlate failed and successful authentication events using structured fields (account name, logon type, source IP, and timestamp) rather than fragile text joins.
- Document findings in a repeatable, audit-ready format suitable for SOC handoffs.

## Project Architecture

This project operates as a local forensic and log-analysis workflow on a Windows host:

1. **Event Sources & Log Channels:** Windows LSASS, LSA, and Security Auditing providers emit events into `%SystemRoot%\System32\Winevt\Logs\Security.evtx`.
2. **Interactive Triage (`eventvwr.msc`):** Used for visual inspection, quick XML/Friendly view checks, and exporting filtered `.evtx` snapshots.
3. **CLI & Scripting Layer (PowerShell `Get-WinEvent`):** Primary modern engine for XPath/Hashtable filtering, XML event-data extraction, CSV exports, and account/IP correlation.
4. **Legacy SQL-Style Parsing (Log Parser 2.2):** Optional utility for batch `.evtx` queries and CSV exports where legacy runbooks still reference it.
5. **Analyst Artifacts:** Exported `.evtx` snapshots and `.csv` / `.json` reports stored in a dedicated investigation workspace.

## Architecture Diagram

```mermaid
flowchart LR
    subgraph Host["Windows Lab Host (WIN-LAB-DC01 / 192.168.56.10)"]
        AUD["Windows Security Auditing<br/>(Event IDs 4624, 4625, 4672)"]
        EVTX["Security.evtx<br/>(Winevt/Logs)"]
        EVWR["Event Viewer<br/>(eventvwr.msc)"]
        PS["PowerShell (Admin)<br/>Get-WinEvent + XML Parse"]
        LP["Log Parser 2.2<br/>(-i:EVTX -o:CSV)"]
    end

    subgraph Artifacts["Investigation Artifacts (./artifacts)"]
        SNAP["FailedLogins.evtx<br/>SuccessfulLogins.evtx"]
        CSV["FailedLogins.csv<br/>CorrelatedLogins.csv"]
    end

    AUD --> EVTX
    EVTX --> EVWR
    EVWR --> SNAP
    EVTX --> PS
    SNAP --> LP
    PS --> CSV
    LP --> CSV
```

## Lab Environment and Prerequisites

### Hardware & Virtualization
- **Host/VM:** Windows Server 2019/2022/2025 or Windows 10/11 Pro/Enterprise (x64) in VirtualBox, VMware Workstation, or Hyper-V.
- **Resources:** 2+ vCPUs, 4 GB+ RAM, 40 GB+ disk space.
- **Example Lab Identity:** Hostname `WIN-LAB-WKSTN01`, IP `192.168.56.10` (host-only lab subnet).

### Software & Access Prerequisites
- Working knowledge of Windows file paths and command-line shells.
- **Local Administrator** (or *Event Log Readers* / *Manage auditing and security log* rights) to read the `Security` log.
- Advanced Audit Policy configured for **Account Logon** and **Logon/Logoff** events (Success and Failure) so `4624` and `4625` are populated.

## Tools and Technologies

| Tool / Component | Role | Native vs. Additional | Notes |
| :--- | :--- | :--- | :--- |
| **Event Viewer (`eventvwr.msc`)** | GUI log inspection & `.evtx` export | Native | Built into Windows. |
| **PowerShell (`Get-WinEvent`)** | Primary querying, XML parsing, correlation | Native | Preferred over deprecated `Get-EventLog`. |
| **Log Parser 2.2** | SQL-like batch querying of log files | Additional install | Legacy Microsoft utility (`LogParser.msi`). |

## Installation and Configuration

### 1. Verify Audit Policy (PowerShell - Run as Administrator)

```powershell
# Confirm Audit Logon and Audit Account Logon are enabled
auditpol /get /category:"Logon/Logoff","Account Logon"
```

### 2. Install Microsoft Log Parser 2.2 (Command Prompt or PowerShell - Admin)

1. Download **Log Parser 2.2** (`LogParser.msi`) from the [Microsoft Download Center](https://www.microsoft.com/en-us/download/details.aspx?id=24659).
2. Install using the GUI wizard or silent MSI install:

```cmd
msiexec /i "C:\Users\<REPLACE_USER>\Downloads\LogParser.msi" /qn
```

### 3. Verify Installation

```powershell
# Check default 32-bit installation path on 64-bit Windows
Test-Path "C:\Program Files (x86)\Log Parser 2.2\LogParser.exe"
"C:\Program Files (x86)\Log Parser 2.2\LogParser.exe" -h | Select-Object -First 10
```

## Step-by-Step Practical Exercises

Create a working folder first (executed in PowerShell as Administrator):

```powershell
New-Item -ItemType Directory -Path "C:\LabLogs\Project01" -Force | Out-Null
Set-Location "C:\LabLogs\Project01"
```

### Exercise 1: Accessing Windows Event Logs Using Event Viewer

**Objective:** Navigate Windows Event Log channels and locate authentication events in the `Security` log.

**Steps:**
1. On the Windows desktop/VM, press `Win + R`, enter `eventvwr.msc`, and press `Enter`.
2. Expand **Applications and Services Logs** / **Windows Logs** in the left pane to inspect `Application`, `Security`, `Setup`, `System`, and `Forwarded Events`.
3. Select **Windows Logs > Security** and inspect recent entries in the center pane.
4. Select an event and review both the **General** tab and the **XML View** tab to see structured `EventData` fields.

**Configuration / Commands:**
No CLI commands required; GUI workflow (`eventvwr.msc`).

**Expected Output:**
Events appear with columns for Level, Date and Time, Source, Event ID, and Task Category.

**Validation:**
Confirm the `Security` log is non-empty and displays `EventData` nodes in the **XML View** tab.

### Exercise 2: Filtering and Exporting Event Logs

**Objective:** Filter the `Security` log for failed logon events (`4625`) and export a portable `.evtx` snapshot.

**Steps:**
1. In **Event Viewer**, right-click **Security** and select **Filter Current Log...**.
2. In **Includes/Excludes Event IDs**, enter `4625` and click **OK**.
3. Right-click **Security** again and select **Save Filtered Log File As...**.
4. Save to `C:\LabLogs\Project01\FailedLogins.evtx` (keep display information enabled if prompted).
5. Repeat the filter for `4624` and save as `C:\LabLogs\Project01\SuccessfulLogins.evtx` for correlation in Exercise 5.

**Configuration / Commands:**
```powershell
# PowerShell equivalent for reproducible exports (Run as Administrator)
wevtutil epl Security C:\LabLogs\Project01\FailedLogins.evtx /q:"*[System[(EventID=4625)]]"
wevtutil epl Security C:\LabLogs\Project01\SuccessfulLogins.evtx /q:"*[System[(EventID=4624)]]"
```

**Expected Output:**
`FailedLogins.evtx` and `SuccessfulLogins.evtx` exist in `C:\LabLogs\Project01\`.

**Validation:**
```powershell
Get-ChildItem C:\LabLogs\Project01\*.evtx | Select-Object Name, Length, LastWriteTime
```

### Exercise 3: Parsing Event Logs Using Log Parser

**Objective:** Extract structured fields from an exported `.evtx` file into CSV using Log Parser 2.2.

**Steps:**
1. Open **Command Prompt** (or PowerShell) with administrative privileges.
2. Navigate to `C:\LabLogs\Project01`.
3. Run the `EVTX` input query (not `EVT`, which targets legacy Windows XP/2003 `.evt` files).
4. Inspect the resulting `FailedLogins.csv`.

**Configuration / Commands:**
```cmd
"C:\Program Files (x86)\Log Parser 2.2\LogParser.exe" -i:EVTX -o:CSV "SELECT TimeGenerated, EventID, ComputerName, Strings INTO C:\LabLogs\Project01\FailedLogins.csv FROM C:\LabLogs\Project01\FailedLogins.evtx"
```

**Expected Output:**
Console prints statistics (elements processed, output rows written) and creates `FailedLogins.csv`.

**Validation:**
```cmd
type C:\LabLogs\Project01\FailedLogins.csv | more
```

### Exercise 4: Analyzing Event Logs Using PowerShell

**Objective:** Query `4625` events directly with `Get-WinEvent` and export structured records rather than formatted text tables.

**Steps:**
1. Open **PowerShell** as Administrator.
2. Filter the `Security` log for Event ID `4625` using `-FilterHashtable`.
3. Extract key XML fields (`TargetUserName`, `IpAddress`, `LogonType`, `Status`, `SubStatus`) and export to CSV for spreadsheet or SIEM ingestion.

**Configuration / Commands:**
```powershell
$failedEvents = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625 } -ErrorAction Stop |
    ForEach-Object {
        $xml = ([xml]$_.ToXml()).Event.EventData.Data
        [PSCustomObject]@{
            TimeCreated    = $_.TimeCreated
            EventId        = $_.Id
            Computer       = $_.MachineName
            TargetUserName = ($xml | Where-Object Name -eq 'TargetUserName').'#text'
            LogonType      = ($xml | Where-Object Name -eq 'LogonType').'#text'
            IpAddress      = ($xml | Where-Object Name -eq 'IpAddress').'#text'
            Status         = ($xml | Where-Object Name -eq 'Status').'#text'
            SubStatus      = ($xml | Where-Object Name -eq 'SubStatus').'#text'
        }
    }

$failedEvents | Format-Table -AutoSize
$failedEvents | Export-Csv -Path "C:\LabLogs\Project01\FailedLogins_PS.csv" -NoTypeInformation
```

**Expected Output:**
A clean table of failed logons with parsed account, logon type, IP, and NTSTATUS codes, saved to `FailedLogins_PS.csv`.

**Validation:**
```powershell
Import-Csv "C:\LabLogs\Project01\FailedLogins_PS.csv" | Measure-Object | Select-Object -ExpandProperty Count
```

### Exercise 5: Correlating Events for Comprehensive Analysis

**Objective:** Correlate `4625` (failed logon) and `4624` (successful logon) events by account and source IP to spot potential account compromise after brute-force attempts.

**Steps:**
1. Export parsed `4624` records from `SuccessfulLogins.evtx` (or live `Security` log) using PowerShell.
2. Match `TargetUserName` and `IpAddress` between failed (`4625`) and successful (`4624`) records.
3. Flag any pair where a successful logon occurs within a tight window (e.g., 15 minutes) after one or more failures.

**Configuration / Commands:**
```powershell
function Get-AuthEvents {
    param([int[]]$EventId)
    Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $EventId } -ErrorAction SilentlyContinue |
        ForEach-Object {
            $data = ([xml]$_.ToXml()).Event.EventData.Data
            [PSCustomObject]@{
                TimeCreated    = $_.TimeCreated
                EventId        = $_.Id
                TargetUserName = ($data | Where-Object Name -eq 'TargetUserName').'#text'
                LogonType      = ($data | Where-Object Name -eq 'LogonType').'#text'
                IpAddress      = ($data | Where-Object Name -eq 'IpAddress').'#text'
            }
        }
}

$failures  = Get-AuthEvents -EventId 4625
$successes = Get-AuthEvents -EventId 4624

$correlated = foreach ($ok in $successes) {
    $priorFails = $failures | Where-Object {
        $_.TargetUserName -eq $ok.TargetUserName -and
        $_.IpAddress -eq $ok.IpAddress -and
        $_.TimeCreated -lt $ok.TimeCreated -and
        ($ok.TimeCreated - $_.TimeCreated).TotalMinutes -le 15
    }
    if ($priorFails) {
        [PSCustomObject]@{
            User            = $ok.TargetUserName
            IpAddress       = $ok.IpAddress
            FailCount_15m   = ($priorFails | Measure-Object).Count
            LastFailTime    = ($priorFails | Sort-Object TimeCreated -Descending | Select-Object -First 1).TimeCreated
            SuccessTime     = $ok.TimeCreated
            SuccessLogonTyp = $ok.LogonType
        }
    }
}

$correlated | Export-Csv -Path "C:\LabLogs\Project01\CorrelatedLogins.csv" -NoTypeInformation
$correlated | Format-Table -AutoSize
```

**Expected Output:**
`CorrelatedLogins.csv` listing accounts that succeeded shortly after failed attempts from the same IP.

**Validation:**
```powershell
Test-Path "C:\LabLogs\Project01\CorrelatedLogins.csv"
```

## Configuration Examples and Commands

- **Check top failing accounts (last 7 days):**
  ```powershell
  Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4625; StartTime=(Get-Date).AddDays(-7) } |
      ForEach-Object { (([xml]$_.ToXml()).Event.EventData.Data | Where-Object Name -eq 'TargetUserName').'#text' } |
      Group-Object | Sort-Object Count -Descending | Select-Object -First 10 Name, Count
  ```

## Dashboard and Monitoring Examples

Standalone `.evtx` exports are best suited for ad-hoc forensics. For continuous monitoring, forward `Security` events via **Windows Event Forwarding (WEF)** or an agent (e.g., Wazuh, Elastic Agent, Splunk Universal Forwarder, or Azure Monitor Agent) into a SIEM, then build panels for:
- Failed vs. successful logons by `LogonType` (`2` Interactive, `3` Network, `10` RemoteInteractive).
- `4625` bursts grouped by `IpAddress` and `SubStatus` (e.g., `0xC000006A` bad password vs. `0xC0000064` unknown user).
- `4672` (special privileges assigned) occurring outside business hours.

## Alerting and Notification Configuration

- **Threshold Rule (SIEM/SOAR):** Trigger a medium/high alert when `count(4625) >= 10` for the same `TargetUserName` or `IpAddress` within 5 minutes.
- **Sequence Rule:** Trigger a high-severity incident when `4625` (5+ events) is followed by `4624` for the same account within 15 minutes, especially with `LogonType` `3` or `10`.
- **Local Script Notification:** Use `Send-MailMessage` only if your internal SMTP relay supports authenticated TLS; otherwise write alerts to a dedicated log/webhook.

## Troubleshooting Guide

| Symptom | Likely Cause | Resolution |
| :--- | :--- | :--- |
| `Get-WinEvent: Attempted to perform an unauthorized operation` | Shell not elevated or missing log rights | Run PowerShell as Administrator or grant *Event Log Readers*. |
| Log Parser fails on `.evtx` | Used `-i:EVT` or invalid SQL columns | Use `-i:EVTX` and query valid schema columns (`TimeGenerated`, `EventID`, `Strings`). |
| Empty `4625`/`4624` results | Audit policy disabled | Enable Account Logon / Logon auditing via GPO or `auditpol`. |
| `Export-Csv` / correlation misses fields | Parsing `Message` text instead of XML | Extract from `Event.EventData.Data` by `Name` attribute. |

## Security Best Practices

- **Least Privilege:** Restrict `Security` log read access to SOC/IR roles; avoid leaving permanent local admin sessions open.
- **Network Segmentation & Firewall:** Isolate lab VMs on host-only/internal networks; block RDP (`TCP 3389`) and SMB (`TCP 445`) from untrusted subnets.
- **Encryption & Forwarding:** Use TLS-encrypted log forwarding (WEF with HTTPS, syslog/TLS, or SIEM agents) in production.
- **Integrity & Retention:** Protect archived `.evtx` files with read-only ACLs and hashes; never commit real logs, hostnames, IPs, or credentials to Git.
- **Patching:** Keep Windows OS, PowerShell, and monitoring agents updated.



## Learning Outcomes

- Differentiate raw log inspection, structured XML parsing, and cross-event correlation.
- Avoid brittle text-based exports (`Format-Table | Out-File`) when building repeatable incident-response scripts.
- Understand why legacy utilities like Log Parser 2.2 require careful schema and format awareness.

## Official Documentation and References

- [Microsoft Learn: Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)
- [Microsoft Download Center: Log Parser 2.2](https://www.microsoft.com/en-us/download/details.aspx?id=24659)
- [Microsoft Learn: Audit Policy Recommendations](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/appendix-l--ready-to-use-audit-policy-settings)

## Conclusion

Combining Event Viewer for quick triage, PowerShell `Get-WinEvent` for structured extraction and correlation, and verified export formats gives you a reliable baseline for Windows incident investigation—and a clean foundation for future SIEM and Active Directory monitoring labs.
