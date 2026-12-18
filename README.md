# PhantomGuard for Windows

PhantomGuard watches decoy files, checks downloads and helps you review suspicious files alongside Microsoft Defender. Wisp shows which monitors are running and what needs your attention. Reports and encrypted quarantine stay on your PC.

## Download and install

**[Download PhantomGuard for Windows x64](https://github.com/ongitsanogu/PhantomGuard/releases/download/v0.9.7-preview.1/PhantomGuard-Setup-x64.msi)** · [Portable ZIP](https://github.com/ongitsanogu/PhantomGuard/releases/download/v0.9.7-preview.1/PhantomGuard-Portable-x64.zip) · [Release notes and checksums](https://github.com/ongitsanogu/PhantomGuard/releases/tag/v0.9.7-preview.1)

Version **0.9.7 Preview 1** includes the .NET desktop runtime. Windows publisher signing is still pending. Quit an older copy from the tray before upgrading manually. Install the MSI for your Windows account or extract the entire portable ZIP into its own folder. Use one copy at a time.

[Build from source](#developer-guide) · [Test coverage and limitations](TESTING.md) · [License](LICENSE)

## Preview

![PhantomGuard dashboard with Wisp and monitoring status](docs/phantomguard.png)

*The dashboard uses synthetic test data.*

## Updates

After setup, PhantomGuard checks GitHub once a day while running, including in the tray. Open **Settings → Updates** to turn off automatic checks, check manually or view all releases. A new verified version appears on Overview and in Settings. Preview builds include newer previews. A failed check leaves monitoring running and shows the status in Settings.

Choose **Download and install**, then confirm the version. PhantomGuard downloads only after approval. It verifies a pinned RSA-PSS signature covering the version, package name, size and SHA-256 digest, then checks the downloaded bytes. Windows may still report an unknown publisher. Versions before 0.9.7 need one manual upgrade.

- **Portable ZIP** — Keep the app in a dedicated local folder. The updater closes the current copy, keeps the old folder beside it as a backup and reopens the new version at the same path. Keep personal files outside that folder.
- **MSI** — The app opens Windows Installer and closes. Finish setup, then reopen PhantomGuard from Start.

Run updates as a standard user. Review open incidents and stop experimental response sessions first. Monitoring pauses during the restart. Preferences and encrypted quarantine remain in the separate Windows profile. GitHub receives standard web request information including your IP address. Update requests never include monitored files or Activity.

## Downloads

Routine checks, incomplete checks without a risk finding, and missing or offline-unverified signatures appear in **Activity → Downloads**. They stay out of the default feed, recent activity, bell and popups. Detections, signature mismatches, suspicious file content, Windows blocks and quarantine actions remain visible. An incomplete check leaves the file unverified.

**Keep real-time protection on.** A program can run before a background check finishes. No build guarantees detection of a remote access trojan. Never open suspected malware to test the app.

Experimental builds offer separate, opt-in **Reader response** and **Running downloads** sessions. They attempt to pause one verified app after launch. A confirmed pause can be reviewed and ended. Ending the app can lose unsaved work. Temporary filters cover the account and executable path. Internet isolation and native recovery are unverified. Keep these features limited to harmless fixtures in disposable guests.

## Get started

1. **Open one copy.** Quit an older version using its tray menu. Extract the entire portable ZIP and open **PhantomGuard.exe**, or install **PhantomGuard-Setup-x64.msi** for your Windows account and use the Start menu. Leave the runtime files together. Both editions use the same local profile. Keep Windows security checks enabled if Windows blocks the unsigned build.
2. **Choose Automatic setup → Enable protection.** Review the folder and sign-in choices once. A new profile uses Balanced, 28 synthetic markers, background download checks, automatic quarantine, daily testing and tray launch at sign-in. A previously selected preset, decoy list, startup preference and privacy choices are kept. Automatic setup explicitly switches Observe to Balanced and resumes a pause. Choose **Customize** for a smaller setup.
3. **Check Protection.** The app shows actual availability for each monitor. **Test protection** uses temporary data for an access and change test. The complete exercise uses a harmless test verdict in a separate folder to check the download watcher, encryption, verified recovery and cleanup. It measures the mechanism only. See **Results** for the most recent test.
4. **Leave PhantomGuard running.** Closing the dashboard normally returns it to the tray. Right-click the tray icon for **Scan a file**, **Review alerts**, **View quarantine** or **Quit PhantomGuard**. Turning off **Close to system tray** makes closing the window stop monitoring. Quitting always stops checks.

Existing profiles do not silently enable catch-up, ZIP inspection, daily tests or new automatic actions. Use **Protection → Automatic setup → Set up** to enable the set, or adjust each control separately. When changing portable folders, use **Settings → Start with Windows → Use this copy** if the old copy is still registered. Check this setting after an MSI upgrade too. An older installer may remove the shortcut on upgrade. **Repair** restores a missing shortcut for this copy.

## What runs automatically

| Feature | Behavior |
|---|---|
| Downloads | Check eligible files directly under `%USERPROFILE%\Downloads`. This is the exact folder shown in setup. Files in other folders, including redirected Downloads, are outside this watch. Limit 32 MiB per file. |
| Catch-up | When enabled, check eligible files created or changed in the last seven days at startup, after a pause and about every 30 minutes. Live arrivals have priority. A pass visits up to 8,192 files and queues up to 96 files or 512 MiB. Busy and partial passes retry. Very large folders can exceed coverage. Use **Downloads → Recheck recent files** to ignore previous receipts. |
| ZIPs | Optional background review and standard manual review inspect a single ZIP layer in memory. Up to 256 directory entries, 24 eligible members, 16 MiB per member and 32 MiB total decompressed bytes. Members are never extracted to disk. Nested, encrypted, damaged and over-limit contents may be unverified. |
| Automatic quarantine | With explicit consent, Balanced and Strict isolate an eligible download if the Windows antivirus provider reports malware or the entire file matches a manual hold by SHA-256. A malware result inside a ZIP can isolate the whole ZIP. An inner match to a manual hold creates an advisory only. |
| Daily checks | Run while enabled and due. Scheduled tests use the full restore exercise when automatic quarantine is active. Observe tests file signals only. The app retries interrupted watchers, checks for missing owned markers and refreshes available Defender health information. |
| Sign-in monitoring | Check current-user Run, RunOnce and Startup entries at the configured interval. Optional comparison across launches checks for added or changed entries against a recent local fingerprint list. Entries stay unchanged. |
| Windows alerts | Listen for available Defender threats, remediation results, blocked actions and protection changes. Windows controls these actions and the availability of the event log. |
| Pause | Choose 15 minutes, 1 hour or until manually resumed. A timed pause resumes on the next maintenance tick after expiry or at the next launch. Pausing leaves existing markers and quarantine intact. |

Supported download extensions are `.exe`, `.msi`, `.msix`, `.ps1`, `.bat`, `.vbs`, `.cmd`, `.js`, `.scr`, `.dll`, `.com`, `.cpl`, `.hta`, `.jar`, `.jse`, `.vbe`, `.wsf`, `.pif`, `.lnk` and optionally `.zip`. Some notifications can be missed. Busy files are retried. Unavailable providers, unreadable items and altered files can prevent verification.

Automatic quarantine is off until you enable it. **Protection → Auto quarantine** enables automatic holds separately from catch-up. Observe and Pause suppress automatic holds. Turning off download checks revokes the associated automatic options. An unsigned program, a suspicious name, a policy-only verdict or a decoy read alone cannot trigger an automatic hold.

## Review a suspicious file

Leave the file closed. Drag a single regular local file onto the window, press **Ctrl+O** or choose **Scan a file**. Neither check opens the selected file in its associated app.

- **Quick check** uses the Windows antimalware interface (AMSI), offline embedded signature verification for Windows program files, local observations and manual hold matches. It does not need elevation. The report says the separate Defender scan was not requested.
- **Start scan** also requests a Microsoft Defender custom scan. Windows may ask for administrator approval. PhantomGuard matches recent Defender events 1116–1119 to the selected path. The report includes up to five findings with the available threat names, severity and actions. A concurrent check of the same path can also appear. The app waits up to three minutes after starting the command. A timeout does not terminate Defender.
- **Save report** writes a new text file. Reopen saved results in **Activity → Scans**. Minimal history keeps only the outcome, so save important details before closing the report.

**Review before opening** can appear for a program without an antivirus detection. The app looks for misleading names, unverifiable signatures and combinations of networking, input monitoring or screen capture references. These limited checks can miss threats or flag legitimate tools. A valid signature does not establish safety. The signature check uses the local certificate cache. Windows antivirus can use its own cloud settings.

**No detection reported** cannot certify a file. Defender exit code zero can also mean remediation succeeded. The combined report checks matching records and verifies that the file stayed the same. Incomplete checks stay visible. Empty, unreadable or larger files may receive a Defender result without the additional quick checks. AMSI and the custom scan can use the same antivirus provider.

## Alerts and recovery

Press **Ctrl+F** to search Activity. The bell opens the review queue, with urgent entries first. Marking an alert reviewed keeps the event and any held file. **Mark all reviewed** leaves newer alerts alone. The 24-hour totals count download reports and automatic holds in the retained history. Each download report explains which checks ran and what happened.

For an eligible file, use **Quarantine this file** on a fresh report or **Quarantine → Isolate a file**. The app checks the original file identity and content again, verifies the encrypted copy, then removes the original. Manual holds made in 0.9.4 or later can match identical new downloads until the manual hold is restored or deleted. Automatic holds never create their own lasting match rule. File renames alone do not change the digest.

Restore uses the same Windows account, checks the original location, preserves supported Windows origin metadata and never overwrites an existing file or launches a program. A restored file can be checked again. Keep unknown files isolated. Permanent deletion takes a separate confirmation. A failed operation may leave an encrypted copy and the original. Check both the report and Quarantine. Files with unsupported extra streams and read-only files are left in place.

If you already ran a suspected RAT, save your work and use [Microsoft Defender Offline](https://support.microsoft.com/en-us/windows/security/threat-malware-protection/virus-and-threat-protection-in-the-windows-security-app) in Windows Security. This restarts Windows.

## Windows startup

**Settings → Startup → Start with Windows** creates a standard shortcut for the current Windows account. The shortcut launches PhantomGuard at sign-in. It cannot run before login. You can turn it off at any time. Turning it on before setup opens the dashboard and does not enable monitoring.

**Start in tray** keeps the dashboard closed on automatic launch once setup is complete. Turn it off to see the dashboard at sign-in. Disabling **Close to system tray** also forces visible startup. Indefinite pauses stay in effect across sign-ins.

**Shortcut ready** means the shortcut targets this copy. Windows may separately disable startup items. If the app does not open, check [Startup apps in Windows Settings](https://support.microsoft.com/en-us/windows/experience/startup-boot/configure-startup-applications-in-windows). Use **Repair** for a missing shortcut. An unrelated shortcut with the same name is left alone.

## Appearance and monitoring

- The app uses a true black window background with dark controls, a dimmer halo and muted violet accents. Wisp keeps his original appearance and animation.

- **Settings → Protection controls → Choose files** opens the decoy library. A new setup offers 28 files in five groups. Existing profiles keep their previous selection. Choose **Sessions** for cookies.txt, cookies.json, discordtoken.txt, Discord Backup.json and sessions.csv. **All 28** selects every group. Review the folder and choose **Apply changes** to activate your selection.
- Every session export is fictional and unusable. PhantomGuard never needs your cookies, tokens or seed words, and never modifies a browser, wallet or Discord profile. A program that skips the decoy folder will not trigger these markers. Backup clients, indexers and security software can read them too.
- **Edit rules** changes the grouping window, distinct-file threshold, repeat delay, sign-in interval and warning priority. **Minimal history** hides the detail field in new decoy, sign-in, Defender, scan and download records. It leaves prior entries and event titles intact.
- **On this PC** explains storage and cloud choices. Automatic update checks can be disabled under Settings. Windows and your antivirus retain their own network and sample-submission settings.
- Wisp reacts to clicks and follows the pointer inside his button. His 40 awake and 10 resting lines shuffle independently, without a dialogue log. Settings → Motion disables movement and keeps dialogue available.

## Other controls and limits

| Feature | Behavior |
|---|---|
| Local decoys | Creates only synthetic markers in one selected local folder. Uses Windows opportunistic locks to signal conflicting access and directory notifications for changes. An access event alone cannot establish that data was copied or identify the reader. There is a rearming interval and some filesystems may not support these notifications. |
| Read attribution | Optional existing Windows 4663 audit events for selected marker paths. This needs the appropriate log access and prior auditing. It never enables system auditing. Seeing “listening” is not a guarantee of events. |
| Presets | Balanced groups routine activity, Strict brings single-access events to your attention, and Observe stores history without PhantomGuard desktop alerts. No preset disables Defender. |
| Reader review | When read attribution is available, look for multiple decoy groups read by one matching app in the desktop session. Check the process ID, start time and image path before correlating a current non-loopback TCP connection. LAN traffic counts. A connection does not establish an upload or its direction. |
| Automatic reader checks | Optional and off by default. After a grouped reader alert with a connection, submit an eligible on-disk EXE under the local Downloads folder (up to 16 MiB) to Windows AMSI. Requires existing file auditing. Observe skips these scans. If the reader has exited or another scan is running, the file may go unchecked. The result applies to the file, not to the app’s memory. |
| Windows signals | Checks this account’s sign-in entries every 15, 45 or 120 seconds. Notification and health checks depend on Windows log and provider availability. Sign-in changes are not proof of a RAT. |
| New downloads | Checks wait for writes to settle before passing bytes to Windows AMSI. The app checks one file at a time. |
| Manual scan | Requests a custom scan from Microsoft Defender without opening the selected file. View the result and reported actions in PhantomGuard. A completed scan cannot certify safety. |
| Quarantine | Manual or opted-in automatic isolation of local downloads up to 32 MiB. A Windows user-protected copy is verified before removing the source. Restore does not overwrite existing files or start the file. Permanent deletion requires confirmation. Quarantine does not stop running processes. Review permissions and keep independent backups. |
| Connections | On-demand, local TCP snapshot. Counts currently established connections for accessible desktop session apps. No probing or packet capture. |
| Privacy | Per-account SQLite history. Choose 7, 30 or 90 days. History can include file basenames, application names and sign-in entry names. Search checks the latest 4,000 retained records. Only 50 rows are displayed at once. Diagnostic exports contain summary fields. |
| Motion | Wisp, the dials, dust and subtle interface animations run while visible, including when the window is unfocused. Wisp rests while monitoring is paused. Motion defaults to on independently of the Windows setting. Turn it off under Settings. Rendering stops when minimized or closed. |
| Performance | Enable Advanced view in Settings to see working set, private committed memory and CPU as a share of the whole computer. Measurements refresh every three seconds while that page is visible. The app releases dashboard resources after returning to the tray. |

**Keep Windows real-time protection on.** This preview does not automatically pause an application, kill a process, change firewall rules or isolate network traffic. It cannot guarantee that a threat will be caught before it runs or sends data. Do not rely on it as your sole security product.

## Local data and leaving the app

PhantomGuard uses the current user’s Local AppData subfolder named PhantomGuard. No accounts, telemetry or online reputation service. Update preferences and the last check are stored separately in `updates-v1.json`. Windows, Defender and other installed antivirus providers retain their own network and sample-submission settings.

The timeline stores filenames and event details according to the selected privacy settings. Catch-up stores hashes of names, size and timestamps in SQLite. They are used for repeat-work checks for up to seven days. It does not skip live file notifications using this index. The optional sign-in comparison uses salted fingerprints of the last list and ignores a baseline older than seven days. Disable the respective feature or clear local history to reset these comparisons. Resetting receipts can cause recent files to be checked again.

The most recent 24 eligible background selections are actionable for up to two hours in the running session. Their full paths and file digests are omitted from the timeline. Quarantine stores encrypted origin and recovery information separately. Other software running under the same Windows account may be able to access local profile data.

Unreadable preferences or a corrupt decoy inventory open a recovery setup. New setup saves a local backup. Unverified marker files stay untouched. If the SQLite database cannot open, the app can keep temporary activity in memory and shows a warning. Check permissions and disk space, then restart. This temporary activity is lost on exit.

When **Close to system tray** is on, closing the dashboard unloads its visuals and monitoring continues while you’re signed in. To stop everything, choose **Quit PhantomGuard** from the tray or Settings. Pausing checks does not remove decoys.

Before uninstalling, decide what to do with quarantined items. Keep untrusted files isolated. **Settings → Reset monitoring** removes the owned sign-in shortcut and unchanged markers. Altered files are preserved. Clear history separately if desired. Turn off **Start with Windows** before uninstalling if you keep the rest of the profile. The installer leaves user-managed startup shortcuts alone. Quit, then uninstall in Windows Settings or remove the portable application directory. Local state and quarantine are intentionally retained. The encrypted copies require the same Windows account. Do not delete the profile if you need them.

## Developer guide

PhantomGuard’s original code and artwork are licensed under [GPL-3.0-only](LICENSE). The portable and MSI distributions include the runtime licenses and third-party notices.

Build from this directory on Windows x64 using the .NET 10 SDK. Self-contained publishing may require one-time NuGet runtime downloads. No third-party UI or monitoring packages are required.

```powershell
dotnet build PhantomGuard.slnx -m:1 -c Release
dotnet run --project EngineChecks -c Release --no-build
dotnet run --project Checks -c Release --no-build
dotnet run --project Checks -c Release --no-build -- --motion
dotnet run --project Checks -c Release --no-build -- --cycle
dotnet publish Desktop -m:1 -c Release -r win-x64 --self-contained true -o dist/0.9.7/PhantomGuard
```

From a clean source checkout, run `.\Packaging\Build.ps1` for the complete verification and packaging process with .NET 10 and WiX 5 available on PATH. The optional parameters `-DotNet`, `-Wix` and `-PackageSource` select local tools and package caches. It runs both test suites, publishes, creates the MSI and portable archives, verifies their payloads and writes SHA256SUMS.txt. It leaves installations and security settings alone.

The optional `--idle` check runs a ten-minute tray benchmark on synthetic marker files with Windows log subscriptions and startup registration disabled. Add `--after-open` to visit the dashboard and diagnostics first. The `--motion` check opens an offscreen WPF presentation source. Use `--cycle` for repeated dashboard and tray transitions. Both tray tests show a temporary Windows notification icon. Checks use private fixture directories under their own build outputs. The icon is included. To refresh after editing Mark.xaml, run `dotnet run --project Icon`.

For packaging in a fresh checkout, run `./Packaging/Build.ps1` in PowerShell with the .NET 10 SDK and WiX 5 on PATH. The script runs the checks, builds the self-contained desktop, bundles source and licenses, verifies the portable ZIP and compares the MSI payload against the published files. See TESTING.md for the release limits.

## Windows references

- [Offline Windows signature verification](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_data)
- [Defender prevention and network events](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-windows-events)
- [File watcher behavior and event loss](https://learn.microsoft.com/en-us/dotnet/api/system.io.filesystemwatcher)
- [ZIP member checksums](https://learn.microsoft.com/en-us/dotnet/api/system.io.compression.ziparchiveentry.crc32)

- [Oplock behavior](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_request_oplock)
- [File access event 4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663)
- [Microsoft Defender command-line scans](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus)
- [Windows AMSI result categories](https://learn.microsoft.com/en-us/windows/win32/api/amsi/ne-amsi-amsi_result)
- [Windows AMSI buffer checks](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-amsiscanbuffer)
- [Defender events](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus)
- [Windows notification icons](https://learn.microsoft.com/en-us/windows/win32/api/shellapi/nf-shellapi-shell_notifyiconw)
- [Notification icon data](https://learn.microsoft.com/en-us/windows/win32/api/shellapi/ns-shellapi-notifyicondataw)
- [Native popup menus](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-trackpopupmenu)
