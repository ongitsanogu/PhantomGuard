# PhantomGuard desktop preview · validation notes

## 0.9.7 Preview 1

The release build runs offline update tests for scheduling, ordered preview tags, invalid signatures, tampered content, unexpected origins, unsafe archive entries, backup and rollback. Desktop tests exercise the automatic check switch. The explicit GitHub check reads published metadata only.

Maintainers use [SignUpdate.ps1](Packaging/SignUpdate.ps1) with the verified release folder on the signing account. Include both returned signature comments verbatim in the GitHub release body. The release key is separate from Windows publisher signing. Only the public key belongs in the repository. Loss of the signing account requires a separate trust transition.

## 0.9.6 Preview 1

Synthetic checks cover ten routine downloads mixed with an actionable event, minimal history, older journal entries, missing signature evidence and independent warning signs. Manual scan reports remain separate. The checks exercise the local journal and notification decisions. Native tray delivery and installation on other machines still require validation.

In a separate development build, five offline Windows Sandbox trials paused and released a known harmless reader while another helper continued running. Time from the second read request to pause ranged from 467 ms to 4.50 seconds. This does not demonstrate prevention before execution, recognition of unknown malware or internet isolation. The automated timing lab uses local guest configuration outside the public build.

## What the tests cover

The Windows x64 release builds from source in this folder. The test runner uses invented file contents in a temporary project fixture. No live malware, personal documents or actual recovery phrases are involved.

On Windows 11 x64 the 0.9.5 Release build completed with zero warnings and errors. **215 engine checks and 232 WPF checks passed.** SDK 10.0.405 and WiX 5.0.2 were used. Tests on the development PC used separate project folders, without installing the app or changing Windows protection settings. The tests use no live malware. They cannot establish a detection rate for remote access trojans.

### Automatic protection and recovery

- A real Windows directory watcher delivered 109 existing synthetic downloads across two capped batches of 96 and 13, followed by 20 concurrent new downloads without duplicate reports. Other tests included a locked file, a moved and replaced folder, unverified ZIP retries, in-place changes and network or redirected folder checks.
- Fixture verdicts tested direct detections, exact matches and detections within ZIP members. Tests cover invalid checksums, nested ZIPs, entry and expansion limits, missing provider results, record privacy, policy-only warnings and a synthetic Windows virus-block error. A signature lookup on a local unsigned project DLL raised a warning without quarantine. In one run the installed .NET runtime binary verified offline.
- A legacy SQLite schema and settings fixture checked automatic migration and opt-in boundaries. Tests covered a corrupt file, settings backup, temporary history, a concurrent repair, retention of an encrypted manual hold, restoration of NTFS download zone data and refusal of unsupported additional streams. No real user profile was migrated by these tests.
- Scheduled tests cover marker access and change, a temporary download watcher, a synthetic verdict, actual encrypted quarantine, verification, restore and cleanup. Exercise results and timed pauses survive restart. Observe skips the quarantine part. Expired and changed startup snapshots were tested with invented records. No startup task was installed on the host.
- The review workflow includes individual and bulk acknowledgement, including an alert arriving during confirmation. UI checks include setup, independent switches, keyboard navigation, the tray label, file drop confirmation, quick scan history and recovery. The suite rendered the dashboard, setup and report at 150% pixel scale in addition to the logical window sizes below. This is separate from changing the physical display’s Windows scaling.

### File reports and Windows signals

The download watcher received real filesystem notifications in an isolated project folder. Tests verified encrypted quarantine, exact matches after a rename, changed bytes with the same timestamps and size, restore conflicts, successful restore and removal of the match rule. Test provider responses covered malware, policy-only warnings and absent detections. Other tests checked busy downloads, alert-only behavior, opt-in and cancellation, Observe and Pause, local warnings and removal of actionable paths from history. No test establishes a detection rate for RATs.

Single-file report checks covered path and archive matching, unrelated detections, successful remediation, action failures, missing records, changed files, timeout, report export, overwrite prevention, minimal history and opening saved results from Activity. The interface checks rendered reports from synthetic Defender events.

The optional EngineChecks flag `--provider-check` ran a real Defender custom scan and Windows AMSI check on freshly generated plain text. A quick check and a full custom scan both reported no detection. Defender status was also queried. The watcher then automatically isolated a renamed copy of a manually held fixture using real Windows provider calls. The original fixture restored byte-for-byte. The check did not use the dashboard’s elevation prompt or test live malware detection. Event timing still needs validation on additional Windows installations.

The startup tests used Windows shortcuts inside a temporary folder. They covered activation before setup, persistence on reopen, tray and dashboard preferences, cancellation and confirmation of switching portable copies, recovery from missing shortcuts, preservation of a conflicting shortcut and removal on reset. Startup at an actual Windows sign-in was not tested. No shortcuts were installed in the user's Startup folder.

All 28 decoys were armed in the test fixture. It confirmed access signals for cookies.txt and discordtoken.txt, recovery after a temporarily locked marker, preserved selections across restarts, and selective cleanup. The reader review tests use synthetic Windows records and process identities. They check separate process lifetimes, delayed events, group thresholds and timing. Current claims cover functional behavior only. No live Windows audit event, malicious antivirus sample or independent security assessment is claimed.

- **EngineChecks** opens one synthetic marker from a separate reader process. It checks access and change signals independently, cleanup, grouping, rearming, selective marker replacement and preservation of existing or modified files. It also checks SQLite retention, monitor pause, restart, preset persistence and redacted reports.
- The same runner tests Windows event interpretation and antimalware results with fixtures. The download test injects a verdict for an inert file. The startup shortcut roundtrip is inside a development folder. The quarantine tests exercise the Windows user-bound encrypted envelope in memory, including tamper rejection.
- **Checks** runs the WPF flow through setup, the sensor test, pausing, resuming, history paging and search, settings, diagnostic preview and reset. It checks Defender status text using fixture values. The test never registers for startup or subscribes to live Windows security events.
- **Motion and sizing** — The WPF clock produced 92 distinct frames with Windows animations off and PhantomGuard motion on. The test compares dial angles and vertical movement, checks that animation stops on minimize and confirms that it resumes on restore. The display checks cover 1192 × 803, 950 × 640 and 780 × 462 logical pixels. The compact navigation restores text labels when the window widens.
- **Wisp** — Checks cover both nonrepeating dialogue sets, movement on successive taps, the sleeve angle at interruption, local pointer tracking and returning to center. Wisp still talks with motion off.
- **Window lifecycle** — Four offscreen open and close cycles confirmed that all 28 markers were armed at each check, the app kept its notification icon and the closed windows became eligible for collection. CPU and memory sampling paused off the Settings page and on minimize.
- **Distribution** — The packaging tool verifies the file hashes inside both ZIP archives. The extracted MSI payload is compared with the published folder by SHA-256 digest. These checks establish file contents only. Keep the separately recorded Sandbox validation results with the build. This preview is unsigned.

## Background and load measurements for 0.9.5

Measurements are local observations during development on an 8 GB PC. Working set includes shared pages. Private committed memory is a different measure. Neither measurement is an upper bound during protection work.

| Ten-minute test | Duration | Mean working set | Peak sampled | Mean private | CPU share |
|---|---:|---:|---:|---:|---:|
| Tray fixture after opening and closing the dashboard | 600.4 s | 79.3 MiB | 90.9 MiB | 29.6 MiB | 0.010% |
| Self-contained trial launched in tray, 3,072 MB offline Sandbox | 607.0 s | 66.0 MiB | 66.3 MiB | 15.6 MiB | 0.024% |

The first run used `Checks --idle --after-open` with 28 markers, synthetic downloads, the daily test and maintenance. Windows event subscriptions and startup registration were off. The Sandbox trial requested the normal Windows monitors and automatic setup with startup registration and desktop alerts off. Windows reported zero process write operations during the idle sampling period. The trial preceded the last sign-in, buffer release and UI refinements. Guest and host memory readings are not directly comparable.

The Sandbox trial used a fresh disposable guest with networking, clipboard and devices disabled and only a read-only test folder shared. The built app created 28 synthetic markers and completed a scheduled protection test. The guest event store contained an alert for grouped synthetic reads, the test download filename and the completed protection exercise. This proves neither live malware detection nor selective network controls.

The optional `EngineChecks --throughput` test uses inert files with an injected no-detection provider. One run measured 437 ms from a small file arrival to a report. A 32-file burst finished in 906 ms with a median of 718 ms. A 32 MiB file took 547 ms. The next file, one byte over the limit, was retained and reported as unchecked. Engine-only private memory went from 59.5 MiB after the large check to 8.4 MiB after 12 idle seconds. Times include the file settling interval. Real antivirus providers and storage speed affect these numbers.

## Resource measurement from 0.9.2

These are local observations from an Intel Core i5-6600T system with four logical processors and 8 GB RAM. Working set includes shared pages. Private committed memory measures a different quantity, so the numbers should not be added together.

| Sample | Working set | Private committed |
|---|---:|---:|
| Test fixture started directly in the tray, 28 markers | 67.6 MiB | 28.2 MiB |
| First dashboard visit | 100.1 MiB | 45.2 MiB |
| After opening and closing the dashboard four times | 86.6 MiB | 29.3 MiB |

These are individual readings from the 0.9.2 test process with Windows event subscriptions and automatic scans off. The following earlier measurement used a different configuration.

### Historical baseline from 0.9.0

The ten-minute tray test opened the dashboard and Advanced view, minimized and restored the window, then closed it to the tray. Three synthetic markers remained in the private test folder. Across **602.8 seconds** the app averaged **78.4 MiB working set**, **33.5 MiB private committed memory** and **0.025% of total CPU**. The highest sampled working set was **89.8 MiB**.

Samples were taken at roughly ten-second intervals. This run used the native tray implementation before the last changes to navigation, history paging and Defender text. It omitted startup registration, Windows event subscriptions and provider checks. The four-cycle test above used the final presentation code. Memory and CPU can differ with all Windows monitors active, large file operations or a visible dashboard.

## Remaining release gates

1. Repeat installation, upgrades, real sign-in, repair, uninstall and profile recovery on additional Windows installations. Check Windows 10 separately. Compatibility outside the supported .NET matrix is best effort.
2. Check Defender status and manual scan results under different antivirus providers. Confirm actual notifications and optional audit records on machines that already have the required Windows policy. Repeat busy and oversized download checks with additional real providers.
3. On isolated hosts only, extend quarantine and recovery checks with harmless sample downloads, including full disks, interrupted writes and failed Windows account recovery. The project fixture is separate from the user's Downloads folder.
4. Measure false alarms with ordinary search indexing, sync software, backups, antivirus and remote assistance. Measure idle use with every Windows monitor running. Test network privacy with optional checks disabled and with the chosen provider’s policy documented.
5. The experimental opt-in response sessions can pause a verified process and install temporary path-scoped network filters. Verify identity, process safety, old and new connection handling, system restart and recovery in isolation. Ending an app requires explicit review. Keep unverified behavior out of public protection claims.
6. Review Windows publisher signing and compatibility before a public stable release. Test interactive MSI upgrades, portable restart, interrupted transfers, offline behavior and recovery independently. Signing update metadata does not provide Windows publisher trust.
