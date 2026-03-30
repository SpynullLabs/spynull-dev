---
title: "My Top 5 DFIR Artifacts and How to Parse Them"
date: 2026-03-29
draft: false
tags: ["DFIR", "Forensics", "Windows", "Eric Zimmerman Tools", "Artifacts"]
categories: ["DFIR"]
description: "Five Windows forensic artifacts every analyst should know — what they tell you, where to find them, and exactly how to parse them."
author: "Jonathan Lewter"
---

If you're breaking into DFIR or just starting to get hands-on with Windows forensics, the sheer number of artifacts can feel overwhelming. Registry hives, event logs, prefetch files, MFT — where do you even start?

This post is my answer to that question. These are the five artifacts I keep coming back to on almost every investigation. They're reliable, well-supported by tooling, and between them they cover execution history, file system activity, and user behavior. Get comfortable with these and you'll have a strong foundation for any Windows-based investigation.

All the tools referenced here are from Eric Zimmerman's suite, which you can download for free at [ericzimmerman.github.io](https://ericzimmerman.github.io). If you're not already using EZ Tools, stop reading this and go get them first.

---

## 1. Prefetch Files

**What they tell you:** A program was executed on this system, when it was last run, how many times it's been run, and which files it accessed during execution.

**Where to find them:** `C:\Windows\Prefetch\` — files end in `.pf`

**Why I love it:** Prefetch is one of the most reliable execution artifacts on Windows. When you're trying to answer "was this malware actually run?" — Prefetch is often your first stop. Even if the binary has been deleted, the Prefetch file may still exist and tell you exactly when it ran.

A few important notes for analysts:
- Prefetch is **enabled by default on Workstations** but disabled by default on Servers. Don't be surprised when it's missing on a server.
- Windows stores up to **128 Prefetch files** on Windows 10/11. Oldest entries get rotated out.
- The filename format is `EXECUTABLENAME-HASH.pf` — the hash is based on the path the executable ran from, which means the same binary run from two different locations will generate two separate Prefetch files.

**How to parse it:**

Use Eric Zimmerman's `PECmd.exe`:

```
PECmd.exe -f "C:\Windows\Prefetch\POWERSHELL.EXE-022A1004.pf"
```

To parse an entire Prefetch directory and export to CSV:

```
PECmd.exe -d "C:\Windows\Prefetch" --csv "C:\output" --csvf prefetch_results.csv
```

**What to look for in the output:**
- **Last run time** — when was this executable most recently executed?
- **Run count** — how many times has this run? A run count of 1 on a suspicious binary is notable.
- **Files referenced** — what DLLs, config files, or other files did the process touch? This is great for identifying staging directories or C2-related file access.

---

## 2. The Master File Table ($MFT)

**What they tell you:** Every file and directory that exists (or has existed) on an NTFS volume — including filename, timestamps (Created, Modified, Accessed, MFT Entry Modified), file size, and whether the file is allocated or has been deleted.

**Where to find them:** `$MFT` lives in the root of every NTFS volume. You can't browse to it normally — you'll need to collect it with a tool like FTK Imager, Kape, or Velociraptor.

**Why I love it:** The MFT is the ground truth for file system activity on Windows. Deleted files, timestamp manipulation, staging directories — it all shows up here. On a live system, you can often recover metadata for files that have already been deleted as long as the MFT entry hasn't been overwritten.

One critical thing to understand: **Windows timestamps are easy to manipulate.** Attackers commonly use timestomping tools to alter the $STANDARD_INFORMATION timestamps (the ones you see in Explorer). But the `$FILE_NAME` attribute has its own separate set of timestamps that are much harder to manipulate legitimately. When you see a discrepancy between the two — that's a red flag.

**How to parse it:**

Use Eric Zimmerman's `MFTECmd.exe`:

```
MFTECmd.exe -f "C:\Evidence\$MFT" --csv "C:\output" --csvf mft_results.csv
```

To target a specific directory in the output:

```
MFTECmd.exe -f "C:\Evidence\$MFT" --csv "C:\output" --csvf mft_results.csv --de "C:\Users\victim\Downloads"
```

**What to look for in the output:**
- **Files in suspicious directories** — `%TEMP%`, `%APPDATA%`, `C:\ProgramData`, `C:\Users\Public`
- **Timestamp discrepancies** — compare `$STANDARD_INFORMATION` vs `$FILE_NAME` timestamps. Inconsistencies suggest timestomping.
- **Deleted files** — entries with `IsDeleted = True` can still contain useful metadata.
- **Unusual file extensions in unexpected locations** — `.exe` or `.dll` in user-writable directories is always worth investigating.

---

## 3. Registry Hives

**What they tell you:** Almost everything about system configuration and user activity — installed software, connected USB devices, recently accessed files, autorun persistence locations, user account information, and much more.

**Where to find them:** The main hives and their locations:

| Hive | Path |
|---|---|
| SYSTEM | `C:\Windows\System32\config\SYSTEM` |
| SOFTWARE | `C:\Windows\System32\config\SOFTWARE` |
| SAM | `C:\Windows\System32\config\SAM` |
| SECURITY | `C:\Windows\System32\config\SECURITY` |
| NTUSER.DAT (per user) | `C:\Users\<username>\NTUSER.DAT` |
| UsrClass.dat (per user) | `C:\Users\<username>\AppData\Local\Microsoft\Windows\UsrClass.dat` |

**Why I love it:** The Registry is a goldmine. A single investigation can pull persistence mechanisms, USB history, recently opened documents, typed URLs, and more — all from Registry hives. The tricky part is knowing which keys to look at. There are hundreds of forensically relevant keys across different hives.

**How to parse it:**

Use Eric Zimmerman's `RECmd.exe` with a batch file to hit all the high-value keys at once:

```
RECmd.exe -d "C:\Evidence\Registry" --bn BatchExamples\kroll_batch.reb --csv "C:\output"
```

The Kroll batch file covers the most commonly relevant forensic keys. You can also use `RegistryExplorer.exe` for a GUI-based approach if you prefer to browse interactively.

For targeted queries — for example, pulling the UserAssist key which tracks GUI program execution:

```
RECmd.exe -f "C:\Evidence\NTUSER.DAT" --kn "SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\UserAssist" --csv "C:\output"
```

**High-value keys to know:**

- **Persistence:** `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` and `RunOnce`
- **USB devices:** `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`
- **Recent documents:** `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`
- **Typed URLs:** `HKCU\SOFTWARE\Microsoft\Internet Explorer\TypedURLs`
- **UserAssist (GUI execution):** `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\UserAssist`
- **SAM (local accounts):** `HKLM\SAM\SAM\Domains\Account\Users`

---

## 4. USN Journal ($UsnJrnl)

**What they tell you:** A chronological log of file system changes on an NTFS volume — file creations, deletions, renames, modifications, and attribute changes. Think of it as a changelog for the file system.

**Where to find them:** `$Extend\$UsnJrnl:$J` — lives on every NTFS volume alongside the MFT. Like the MFT, you'll need a forensic acquisition tool to collect it.

**Why I love it:** The USN Journal gives you something the MFT alone can't — **sequencing**. The MFT tells you a file existed. The USN Journal tells you the order in which things happened. Did the attacker create a file, modify it, then rename it? Did a directory get created right before a batch of files were dropped? The journal captures all of that.

It's also particularly useful for recovering evidence of deleted files. When a file is deleted, the MFT entry may be overwritten relatively quickly. But the USN Journal entry recording that deletion may persist much longer.

One thing to know: **the journal is circular.** Older entries get overwritten by newer ones. On a busy system, the journal may only cover hours or a couple of days. On a quieter system, it could cover weeks.

**How to parse it:**

Use Eric Zimmerman's `MFTECmd.exe` (it handles the USN Journal too):

```
MFTECmd.exe -f "C:\Evidence\$J" --csv "C:\output" --csvf usn_results.csv
```

To filter for a specific filename:

```
MFTECmd.exe -f "C:\Evidence\$J" --csv "C:\output" --csvf usn_results.csv --fn "malware.exe"
```

**What to look for in the output:**
- **FileCreate followed by FileDelete in quick succession** — a classic indicator of a dropper that cleans up after itself.
- **Rename events** — attackers commonly rename binaries to masquerade as legitimate executables.
- **Entries in staging directories** — correlate USN Journal entries with MFT entries to build a fuller picture of file activity.
- **Sequence numbers** — USN Journal entries are sequentially numbered. Gaps in sequence numbers can indicate journal tampering or high system activity.

---

## 5. Shellbags

**What they tell you:** Which folders a user opened in Windows Explorer — including folders on external drives, network shares, and even folders that no longer exist.

**Where to find them:** Stored in the Registry under:
- `HKCU\SOFTWARE\Microsoft\Windows\Shell\BagMRU`
- `HKCU\SOFTWARE\Microsoft\Windows\Shell\Bags`
- `HKCU\SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` (in UsrClass.dat)

**Why I love it:** Shellbags are one of the best artifacts for proving user awareness and intent. If a user claims they never accessed a particular folder or external drive — Shellbags can contradict that. They persist even after the folder or drive has been removed. I've used Shellbag evidence to establish that a user browsed to a staging directory on an external drive that was no longer connected to the system.

They're also incredibly useful for tracking lateral movement — Shellbags will record browsing to network shares, which can tell you which systems a user was poking around on.

**How to parse it:**

Use Eric Zimmerman's `SBECmd.exe`:

```
SBECmd.exe -d "C:\Evidence\Registry" --csv "C:\output" --csvf shellbags.csv
```

For a live system targeting the current user:

```
SBECmd.exe -l --csv "C:\output" --csvf shellbags.csv
```

**What to look for in the output:**
- **External drive paths** — `E:\`, `F:\` entries suggesting USB or external drive access
- **Network share paths** — `\\SERVERNAME\share` entries indicating remote browsing
- **Paths that no longer exist** — if the folder is gone but Shellbags recorded it, that's significant
- **Timestamps** — the first and last interaction timestamps for each folder can help build a timeline

---

## Putting It All Together

These five artifacts complement each other well. Here's a quick mental model for how they fit together on an investigation:

- **Prefetch** → Was this binary executed?
- **MFT** → What files existed on the system and when?
- **USN Journal** → What was the sequence of file system events?
- **Registry** → What persisted, what USB devices connected, what did the user open?
- **Shellbags** → What folders did the user browse to?

No single artifact tells the whole story. But cross-referencing these five gives you execution evidence, file system context, a timeline, persistence indicators, and user activity — which is most of what you need to reconstruct an incident.

Get comfortable collecting and parsing these and you'll be ahead of a lot of people entering the field.

---

**Tools referenced:**
- [Eric Zimmerman's Tools](https://ericzimmerman.github.io) — PECmd, MFTECmd, RECmd, SBECmd, RegistryExplorer
- [KAPE](https://www.kroll.com/en/services/cyber-risk/incident-response-litigation-support/kroll-artifact-parser-extractor-kape) — for artifact collection

---

*Questions or feedback? Hit me at [backbone@spynull.dev](mailto:backbone@spynull.dev) or find me on [LinkedIn](https://linkedin.com/in/jlewt).*
