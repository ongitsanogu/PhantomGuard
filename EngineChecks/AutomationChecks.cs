// SPDX-License-Identifier: GPL-3.0-only
using PhantomGuard.Guard;
using System.IO.Compression;
using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;

internal static class AutomationChecks
{
    static async Task Until(Func<bool> ready,int seconds=10)
    {
        using var limit=new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
        while(!ready())await Task.Delay(50,limit.Token);
    }

    static byte[] Zip(params (string Name,string Text)[] entries)
    {
        using var buffer=new MemoryStream();
        using(var archive=new ZipArchive(buffer,ZipArchiveMode.Create,true))
            foreach(var item in entries)
            {
                using var output=archive.CreateEntry(item.Name).Open();
                output.Write(Encoding.UTF8.GetBytes(item.Text));
            }
        return buffer.ToArray();
    }
    static BufferVerdict Quiet(byte[] _,string __)=>BufferVerdict.NoDetection;
    static BufferVerdict Synthetic(byte[] bytes,string name)=>
        bytes.AsSpan().SequenceEqual("inert check"u8)?BufferVerdict.Malware:BufferVerdict.NoDetection;

    internal static async Task Run(Action<bool,string> require)
    {
        string root=Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,"..","automatic-"+Guid.NewGuid().ToString("N")));
        string inbox=Path.Combine(root,"fixture");
        Directory.CreateDirectory(inbox);
        var vault=new Vault(root,inbox);
        var p=new Preference().WithAutomation();
        require(Vault.DefaultFolder(Vault.Inbox+@"\")==true&&Vault.DefaultFolder(@"\\server\documents")==false&&
            Vault.DefaultFolder(null)==null&&Vault.DefaultFolder(Path.Combine(Vault.Inbox,"other"))==false,
            "redirected Downloads never expands the consented folder");
        require(p.Automatic&&p.CanQuarantine&&p.Decoys.Length==28&&p.Mode==Preset.Balanced&&p.CanStartInTray,
            "automatic setup includes monitoring, local checks and sign-in");
        var optedOut=new Preference{Configured=true,StartWithWindows=false,Decoys=[Bait.Wallet],MinimalHistory=true,Mode=Preset.Strict};
        var upgraded=optedOut.WithAutomation();
        require(upgraded.Automatic&&upgraded.MinimalHistory&&!upgraded.WantsStartup&&upgraded.Decoys.Length==1&&upgraded.Mode==Preset.Strict,
            "upgrades retain individual startup, preset, privacy and decoy choices");
        require(!upgraded.WithoutDownloads().CanQuarantine&&!upgraded.WithoutDownloads().CatchUp&&
            !upgraded.WithoutDownloads().InspectArchives,"disabling downloads revokes dependent consent");
        require(!(p with {Monitoring=false}).CanQuarantine&&!(p with {Mode=Preset.Observe}).CanQuarantine,
            "automatic configuration still honors pause and observe");
        require(WindowsFileEvidence.Block(new IOException("fixture",unchecked((int)0x800700e1)))?.Contains("blocked")==true&&
            WindowsFileEvidence.Block(new System.ComponentModel.Win32Exception(226))?.Contains("removing")==true,
            "Windows virus and unwanted software block results are preserved");
        require(WindowsFileEvidence.Block(new IOException("busy",unchecked((int)0x80070020)))==null&&
            WindowsFileEvidence.Block(new IOException("unrelated",225))==null,
            "sharing errors and unrelated HRESULTs do not imply infection");
        require(!WindowsFileEvidence.IsProgram("MZ sample"u8)&&WindowsFileEvidence.Describe(0).Caution==null&&
            WindowsFileEvidence.Describe(1).Caution!=null&&WindowsFileEvidence.Describe(0x80096010).Label.Contains("mismatch"),
            "offline signature requires a complete header and a successful trust decision");
        var program=Path.Combine(root,"unsigned.dll");
        File.Copy(typeof(GuardSession).Assembly.Location,program);
        var unsigned=FileReview.Read(program,vault,Quiet);
        require(unsigned.Signature is "No embedded signature" or "Unverified offline"&&unsigned.Runnable&&
            unsigned.Concern!=null&&!unsigned.Hold,"unsigned project file produces an advisory with no automatic isolation");
        var noHit=Defender.Describe("unsigned.dll",unsigned.File.Size,45,0,new(true,[]),true);
        var checkedFile=Defender.Combine(noHit,unsigned,true);
        var quick=await Defender.ReviewOnly(program,vault,Quiet);
        require(quick.Quick&&quick.ExitCode==null&&quick.DefenderResult=="Not requested"&&quick.Outcome==ScanOutcome.Review&&
            quick.Provider=="No detection"&&quick.Signature!=null&&!quick.AsText().Contains("Exit code"),
            "quick program review without starting a custom scan");
        var changedQuick=await Defender.ReviewOnly(program,vault,Quiet,unsigned.File with {Identity="changed"});
        require(changedQuick.Outcome==ScanOutcome.Unverified&&changedQuick.Selection==null,"quick recheck rejects stale selection");
        var errorQuick=await Defender.ReviewOnly(program,vault,(_,_)=>BufferVerdict.Unavailable);
        require(errorQuick.Outcome==ScanOutcome.Unverified&&errorQuick.Provider=="Unavailable","quick check missing provider reported");
        var missingQuick=await Defender.ReviewOnly(Path.Combine(root,"missing.exe"),vault,Quiet);
        require(missingQuick.Outcome==ScanOutcome.Incomplete&&missingQuick.Priority==Level.Review,"quick missing file cannot look clear");
        var flaggedQuick=await Defender.ReviewOnly(program,vault,(_,_)=>BufferVerdict.Malware);
        require(flaggedQuick.Outcome==ScanOutcome.Detection&&File.Exists(program)&&vault.Items().Count==0,
            "quick detection reports without moving a manually selected file");
        require(checkedFile.RiskFound&&checkedFile.Outcome==ScanOutcome.Review&&checkedFile.AsText().Contains("Embedded signature")&&
            !checkedFile.AsText().Contains(root),"offline signature is included in the exported advisory without a path");
        var trusted=typeof(object).Assembly.Location;
        using(var input=File.OpenRead(trusted))
        {
            var signature=WindowsFileEvidence.Signature(trusted,input.SafeFileHandle);
            require(!string.IsNullOrEmpty(signature.Label)&&input.CanRead,"runtime signature lookup keeps the caller's file open");
            Console.WriteLine("Runtime offline signature check: "+signature.Label);
        }

        var archivePath=Path.Combine(root,"file.zip");
        FileReview Inspect(byte[] contents,Func<byte[],string,BufferVerdict>? provider=null,bool archives=true)
        {
            File.WriteAllBytes(archivePath,contents);
            return FileReview.Read(archivePath,vault,provider??Quiet,archives);
        }
        var wrapped=Zip(("docs/readme.txt","body"),("app/demo.exe","inert check"));
        var confirmed=Inspect(wrapped,Synthetic);
        require(confirmed.Hold&&confirmed.Antivirus==BufferVerdict.Malware&&confirmed.ArchiveNote?.Contains("inside")==true,
            "positive fixture result on an app inside a ZIP");
        require(!Inspect(wrapped,Synthetic,false).Hold,"archive inspection can be disabled for the background watcher");
        var damagedZip=Zip(("demo.exe","inert check"));
        int center=damagedZip.AsSpan().LastIndexOf("PK\x01\x02"u8);
        damagedZip[center+16]^=1;
        var damage=Inspect(damagedZip,Synthetic);
        require(damage.Partial&&!damage.Hold,"damaged ZIP member cannot qualify for automatic isolation");
        var archiveReview=Inspect(Zip(("example.pdf.exe","test")));
        require(archiveReview.Runnable&&!archiveReview.Hold&&archiveReview.Concern!=null,"disguised archive item produces review only");
        require(Inspect(Zip(("archive.zip","plain"))).Partial,"nested archive warns about partial coverage");
        require(Inspect("plain text"u8.ToArray()).Partial,"invalid archive is never treated as completely checked");
        require(Inspect(Zip(Enumerable.Range(0,257).Select(i=>("file"+i+".txt","")).ToArray())).Partial,
            "archive item cap applied before scanning");
        var capped=Inspect(Zip(Enumerable.Range(0,25).Select(i=>("item"+i+".exe","plain")).ToArray()));
        const int mib=1024*1024;
        require(capped.Partial&&capped.ArchiveNote?.Contains("24")==true&&ArchiveReview.FitsMember(23,16*mib,16*mib)&&
            !ArchiveReview.FitsMember(24,0,1)&&!ArchiveReview.FitsMember(1,0,16*mib+1)&&
            !ArchiveReview.FitsMember(2,32*mib,1)&&!ArchiveReview.FitsMember(1,0,long.MaxValue),
            "archive antivirus call and uncompressed byte budgets enforced");
        require(Inspect(Zip(("innocent.txt","inert check")),Synthetic).Antivirus==BufferVerdict.NoDetection,
            "inner content is checked separately only for eligible types");
        require(!Directory.Exists(Path.Combine(root,"docs"))&&!Directory.Exists(Path.Combine(root,"app")),
            "archive review did not extract files");

        using var events=new Journal(root);
        var shortHint=DownloadStamp.Read(new FileInfo(program));
        events.Remember(shortHint,TimeSpan.FromHours(2));
        require(events.RecentlyChecked().Contains(shortHint.Fingerprint)&&
            !events.RecentlyChecked(DateTimeOffset.Now.AddHours(3)).Contains(shortHint.Fingerprint),
            "incomplete catch-up hints expire early");
        events.ForgetChecks();
        var report=new DownloadReport("private.exe",42,"No detection","Example fixture.",DownloadResult.Review,false,122)
            {Selection=new Candidate(Path.Combine(inbox,"private.exe"),"id",42,34,"private content fingerprint")};
        var alert=new Entry(DateTimeOffset.Now,Kind.Download,report.Priority,report.Title,report.Summary,Download:report);
        events.Add(alert);
        events.Add(new Entry(DateTimeOffset.Now,Kind.Test,Level.Info,"Sensor test passed","test"));
        var early=events.Read(pendingOnly:true).Single();
        require(early.NeedsReview&&early.Event.Download?.Name=="private.exe"&&early.Event.Download.Selection==null,
            "stored download details omit live file selection");
        require(!JsonSerializer.Serialize(early.Event).Contains("private content fingerprint"),"no content fingerprint in history");
        events.Add(new Entry(DateTimeOffset.Now,Kind.Download,Level.Warning,"urgent","example"));
        require(events.Summary() is {Pending:2,Urgent:1,Downloads:1}&&events.Read(pendingOnly:true)[0].Event.Title=="urgent",
            "pending alert count and warning priority");
        events.ReviewThrough(early.Number);
        require(events.Summary() is {Pending:1,Urgent:1}&&events.Get().Count==3,"review never hides newer alerts or removes history");
        events.MarkReviewed(events.Read(pendingOnly:true).Single().Number);
        require(events.Summary().Pending==0&&events.Get().Count==3,"review one alert");
        using(var session=new GuardSession(Path.Combine(root,"runtime"),true))
        {
            session.Configure(new Preference {MinimalHistory=true});
            session.RecordDownload(report with {Result=DownloadResult.Held});
            var redacted=session.Events.Read().Single();
            require(!redacted.Event.Detail.Contains("private")&&redacted.Event.Download==null&&redacted.NeedsReview&&session.Events.Summary().Held==1,
                "minimal history keeps the decision and counts without filenames");
            for(int i=0;i<10;i++)
                session.RecordDownload(report with {Result=i%2==0?DownloadResult.Checked:DownloadResult.NotChecked,
                    CatchUp=i>=5,Selection=null});
            require(session.Events.Summary() is {Pending:1,Urgent:1,Held:1,Downloads:11}&&
                session.Events.Read(includeRoutine:false).Single().Number==redacted.Number&&
                session.Events.Read().Count(row=>row.RoutineDownload&&!row.NeedsReview&&row.Event.Download==null)==10,
                "ten routine receipts stay out of recent activity and the bell even with minimal history");
        }
        var receipt=report with {Signature=unsigned.Signature,Reason=WindowsFileEvidence.Describe(
            unsigned.Signature=="No embedded signature"?0x800B0100u:1u).Caution!,LocalWarning=true};
        require(receipt.SignatureOnly&&receipt.Priority==Level.Info,"signature advisory alone is quiet");
        require((receipt with {Reason="This name hides an executable."}).Priority==Level.Review,
            "unsigned file with an independent warning still requires review");
        require((receipt with {Signature="Signature mismatch"}).Priority==Level.Review,
            "invalid signature remains actionable");
        var legacy=Path.Combine(root,"older-journal");
        Directory.CreateDirectory(legacy);
        using(var oldLog=new Journal(legacy))
        {
            oldLog.Add(alert with {Title="Review download",Download=receipt});
            oldLog.Add(alert);
            // Reproduce the database version used before receipt filtering.
            typeof(Journal).GetMethod("Execute",System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Instance)!
                .Invoke(oldLog,["PRAGMA user_version=0",null,null,null,null,null]);
        }
        using(var upgradedLog=new Journal(legacy))
            require(upgradedLog.Summary() is {Pending:1,Downloads:2}&&upgradedLog.Read().Count==2&&
                upgradedLog.Read(includeRoutine:false).Single().Event.Download?.Reason==report.Reason&&
                upgradedLog.Read(pendingOnly:true).Single().Event.Download?.Reason==report.Reason,
                "upgrade silences advisory-only alerts without losing the receipt or hiding actual concerns");

        string old=Path.Combine(inbox,"old.exe");
        File.WriteAllText(old,"plain");
        File.SetCreationTimeUtc(old,DateTime.UtcNow.AddDays(-9));
        File.SetLastWriteTimeUtc(old,DateTime.UtcNow.AddDays(-9));
        Directory.CreateDirectory(Path.Combine(inbox,"subfolder"));
        File.WriteAllText(Path.Combine(inbox,"subfolder","not-watched.exe"),"inert check");
        File.WriteAllText(Path.Combine(inbox,"not-watched.txt"),"inert check");
        File.WriteAllText(Path.Combine(inbox,"existing.exe"),"inert check");
        File.WriteAllBytes(Path.Combine(inbox,"test.zip"),wrapped);
        File.WriteAllText(Path.Combine(inbox,"ok.msi"),"plain");
        var reports=new ConcurrentQueue<DownloadReport>();
        var diagnostics=new ConcurrentQueue<string>();
        DownloadWatch New(bool canHold=true)=>new(inbox,(_,_,title,_)=>diagnostics.Enqueue(title),
            Synthetic,vault,()=>canHold,events,true,reports.Enqueue);
        using(var first=New())
        {
            first.Start();
            await Until(()=>reports.Count>=3&&!first.Progress.Searching&&first.Progress.Waiting==0);
            require(reports.Count==3&&reports.All(r=>r.CatchUp)&&reports.Count(r=>r.Result==DownloadResult.Held)==2&&
                first.Progress is {Held:2,Reviewed:3,Partial:false},"automatic catch-up isolates detected files and archives in the test folder");
            require(File.Exists(old)&&File.Exists(Path.Combine(inbox,"subfolder","not-watched.exe"))&&File.Exists(Path.Combine(inbox,"not-watched.txt")),
                "old, nested and unsupported files are left untouched");
            require(vault.Items().Count==2&&vault.Items().All(i=>!i.MatchCopies),"automatic isolation creates no permanent copy rule");
            require(events.RecentlyChecked().Count==1&&events.RecentlyChecked().All(k=>k.Length==64),
                "catch-up receipt contains only a metadata fingerprint");
        }
        using(var restarted=New(false))
        {
            restarted.Start();
            await Until(()=>restarted.Progress.LastSweep!=null&&!restarted.Progress.Searching);
            require(restarted.Progress.Waiting==0&&reports.Count==3,"restart skips unchanged downloads");
            require(restarted.Sweep(true),"manual recheck queued");
            await Until(()=>reports.Count>=4);
            require(reports.Last().Name=="ok.msi"&&reports.Last().CatchUp,"manual recheck ignores prior catch-up receipts");
            File.WriteAllText(Path.Combine(inbox,"ok.msi"),"inert check");
            await Until(()=>reports.Count>=5);
            require(reports.Last() is {Result:DownloadResult.Flagged,CatchUp:false}&&File.Exists(Path.Combine(inbox,"ok.msi")),
                "live overwrites always checked while automatic hold is off");
        }
        File.WriteAllText(Path.Combine(inbox,"new-while-off.exe"),"inert check");
        using(var resumed=New())
        {
            resumed.Start();
            await Until(()=>reports.Count>=6);
            require(reports.Any(r=>r.Name=="new-while-off.exe"&&r.Result==DownloadResult.Held&&r.CatchUp),
                "checks a new file from while the monitor was offline");
        }
        require(diagnostics.IsEmpty,"catch-up finished without unexpected warnings");
        events.Clear();
        require(events.Summary()==new ActivitySummary(0,0,0,0)&&events.RecentlyChecked().Count==0&&vault.Items().Count==3,
            "clear history drops receipts without releasing files");
        await Maintenance(Path.Combine(root,"service"),require);
        await Delivery(Path.Combine(root,"arrivals"),require);
        RecoveryChecks.Run(require);
        Origins(Path.Combine(root,"origin"),require);
    }

    static void Origins(string root,Action<bool,string> require)
    {
        string inbox=Path.Combine(root,"tester");
        Directory.CreateDirectory(inbox);
        string original=Path.Combine(inbox,"sample.msi");
        File.WriteAllText(original,"inert data");
        string zone=original+":Zone.Identifier";
        const string origin="[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.invalid/sample\r\n";
        File.WriteAllText(zone,origin);
        var vault=new Vault(root,inbox);
        vault.Isolate(FileReview.Read(original,vault,Quiet).File);
        vault.Resolve(vault.Items().Single(),true);
        require(File.ReadAllText(zone)==origin&&File.ReadAllText(original)=="inert data",
            "restore preserves the original download zone and data");
        require(!Directory.EnumerateFiles(inbox,"*.pgrestore").Any(),"no temporary restore copy remains");
        const string alternate="synthetic stream";
        File.WriteAllText(original+":Extra",alternate);
        var selected=FileReview.Read(original,vault,Quiet);
        try {vault.Isolate(selected.File,true);throw new Exception("Unexpected automatic action on extra data.");}
        catch(IOException){ }
        require(File.ReadAllText(original+":Extra")==alternate&&vault.Items().Count==0,"decline a file with unsupported extra streams");
        string readOnly=Path.Combine(inbox,"readonly.exe");
        File.WriteAllText(readOnly,"fixture data");
        var candidate=FileReview.Read(readOnly,vault,Quiet).File;
        File.SetAttributes(readOnly,FileAttributes.ReadOnly);
        try {vault.Isolate(candidate,true);throw new Exception("Moved a read-only file.");}
        catch(IOException){ }
        finally { File.SetAttributes(readOnly,FileAttributes.Normal); }
        require(File.Exists(readOnly)&&vault.Items().Count==0,"a read-only download is left in place");
    }

    static async Task Delivery(string root,Action<bool,string> require)
    {
        string inbox=Path.Combine(root,"inbox");
        Directory.CreateDirectory(inbox);
        var choices=new Preference{Configured=true,StartWithWindows=false,Decoys=[],Downloads=true,CatchUp=true};
        var start=DateTimeOffset.UtcNow;
        using(var session=new GuardSession(root,true,inbox){FixtureProvider=Quiet})
        {
            session.Configure(choices);
            await Until(()=>session.Downloads.LastSweep!=null);
            string moved=Path.Combine(root,"moved");
            if(!GuardPaths.IsUnder(inbox,root)||!GuardPaths.IsUnder(moved,root)||Directory.EnumerateFileSystemEntries(inbox).Any())
                throw new InvalidOperationException("Expected a new empty fixture directory.");
            GuardPaths.ValidateFolder(inbox);
            Directory.Move(inbox,moved);
            Directory.CreateDirectory(inbox);
            await session.Maintain(start);
            await Until(()=>session.Downloads.LastSweep!=null);
            string delayed=Path.Combine(inbox,"locked.exe");
            using(var output=File.Open(delayed,FileMode.CreateNew,FileAccess.Write,FileShare.None))
            {
                output.Write("busy"u8);
                output.Flush();
                await Task.Delay(1050);
                require(session.Downloads.Waiting==1&&session.Downloads.Reviewed==0,"replaced folder reconnected, locked file pending");
            }
            await Until(()=>session.Downloads.Reviewed>0&&session.Downloads.Waiting==0);
            require(session.Events.Read().Count(e=>e.Event.Download is {Name:"locked.exe",Result:DownloadResult.Checked})==1,
                "readable after contention, checked once");
            session.Configure(choices with {Monitoring=false});
            require(!session.DownloadEvents,"paused after file-lock checks");
        }
        string load=Path.Combine(root,"batch");
        Directory.CreateDirectory(load);
        const int count=109;
        for(int i=0;i<count;i++)File.WriteAllText(Path.Combine(load,$"entry-{i:D3}.exe"),"fixture");
        using var ledger=new Journal(root);
        var outcomes=new ConcurrentQueue<DownloadReport>();
        var notices=new ConcurrentQueue<string>();
        using var batch=new DownloadWatch(load,(_,_,title,_)=>notices.Enqueue(title),Quiet,receipts:ledger,publishResult:outcomes.Enqueue);
        batch.Start();
        await Until(()=>batch.Progress is {Waiting:0,Searching:false,LastSweep:not null},25);
        require(outcomes.Count==96&&batch.Progress.Partial&&notices.Count==1,"bounded catch-up stops and reports a partial pass");
        require(batch.Sweep(),"partial catch-up can continue");
        await Until(()=>batch.Progress is {Waiting:0,Searching:false}&&outcomes.Count>=count,25);
        require(outcomes.Count==count&&!batch.Progress.Partial&&outcomes.Select(o=>o.Name).Distinct().Count()==count,
            "second pass reaches every remaining eligible file without duplicates");
        await Task.WhenAll(Enumerable.Range(0,20).Select(i=>File.WriteAllTextAsync(Path.Combine(load,$"new-{i}.exe"),"new entry")));
        await Until(()=>outcomes.Count>=count+20&&batch.Progress.Waiting==0,25);
        require(outcomes.Count==count+20&&outcomes.Count(o=>!o.CatchUp)==20&&notices.Count==1,
            "concurrent arrivals coalesce without losing live downloads");
        var older=Path.Combine(root,"other-downloads");
        Directory.CreateDirectory(older);
        var unsupported=Path.Combine(older,"unreadable.zip");
        File.WriteAllText(unsupported,"not an archive");
        var notes=new ConcurrentQueue<DownloadReport>();
        using var incomplete=new DownloadWatch(older,(_,_,_,_)=>{},Quiet,receipts:ledger,archives:true,publishResult:notes.Enqueue);
        incomplete.Start();
        await Until(()=>notes.Count>0&&incomplete.Progress.Waiting==0);
        require(notes.Single().Result==DownloadResult.NotChecked,"partial ZIP check is visible as unverified");
        require(incomplete.Sweep(),"subsequent automatic pass starts");
        await Until(()=>!incomplete.Progress.Searching&&incomplete.Progress.Waiting==0);
        require(notes.Count==1,"unchanged incomplete ZIP does not repeatedly alert");
        File.WriteAllBytes(unsupported,Zip(("update.txt","new contents")));
        await Until(()=>notes.Count>1&&incomplete.Progress.Waiting==0);
        require(notes.Last().Result==DownloadResult.Checked&&!notes.Last().CatchUp,"live write bypasses an incomplete check receipt");
    }

    static async Task Maintenance(string root,Action<bool,string> require)
    {
        require(Defender.DescribeHealth(false,true,1,false).RealTime==false&&
            Defender.DescribeHealth(true,null,65535,false).SignatureDays==null,"disabled and unknown Defender status");
        require(Defender.DescribeHealth(true,true,7,false).Outdated&&!Defender.DescribeHealth(true,true,1,false).Outdated,
            "signature age reminder");
        string xml="""<Event><Data Name="Threat Name">Example:Win32/Fixture</Data><Data Name="Action Name">Quarantine</Data><Data Name="Path">C:\private\file.exe</Data></Event>""";
        var parsed=WindowsSignals.Result(1117,xml);
        require(parsed?.Item3.Contains("Example:Win32/Fixture")==true&&parsed.Value.Item3.Contains("Quarantine")&&
            !parsed.Value.Item3.Contains("private"),"Windows event summaries omit resource paths");
        require(WindowsSignals.Result(1119,xml)?.Item1==Level.Warning&&WindowsSignals.Result(5000)?.Item1==Level.Info,
            "Defender action failures and protection recovery");
        require(new[]{1121,1123,1126,1127,5013}.All(id=>WindowsSignals.Result(id,xml) is {} block&&block.Item1!=Level.Info&&
            !block.Item3.Contains("private"))&&new[]{1122,1124,1125,1128}.All(id=>WindowsSignals.Result(id)==null),
            "Defender block records without private paths or audit-only events");
        var inbox=Path.Combine(root,"Downloads");
        Directory.CreateDirectory(root);
        var start=DateTimeOffset.UtcNow;
        using(var session=new GuardSession(root,true,inbox){FixtureProvider=Quiet})
        {
            session.Configure(new Preference{Configured=true,StartWithWindows=false,Decoys=[Bait.Wallet,Bait.Notes],
                Downloads=true,CatchUp=true,AutoQuarantine=true,DailyTest=true,RepairDecoys=true});
            require(!session.DownloadEvents&&session.Issue!=null,"missing download folder reported");
            session.Configure(session.Settings.WithoutDownloads());
            require(session.Issue==null,"disabled monitor clears its old problem");
            session.Configure(session.Settings with {Downloads=true,CatchUp=true,AutoQuarantine=true});
            Directory.CreateDirectory(inbox);
            await session.Maintain(start);
            require(session.DownloadEvents&&session.Issue==null,"automatic recovery after folder becomes available");
            var last=session.LastCheck;
            require(last is {Scheduled:true,Passed:true,Watched:true,Held:true,Restored:true,Cleaned:true},"daily check exercises watcher and restore");
            require(session.Vault.Items().Count==0&&!Directory.EnumerateFiles(inbox).Any()&&!Directory.EnumerateDirectories(root,"check-*").Any(),
                "self-test never touches actual Downloads or vault");
            await session.Maintain(start.AddMinutes(2));
            require(session.LastCheck==last,"no repeated daily exercise");
            string dir=GuardPaths.Folder(Location.Private,root);
            string deleted=Path.Combine(dir,Decoys.FileName(Bait.Wallet));
            string edited=Path.Combine(dir,Decoys.FileName(Bait.Notes));
            File.Delete(deleted);
            File.WriteAllText(edited,"changed by fixture");
            await Until(()=>session.Markers.States.Count(s=>s.Note=="Missing or changed")==2);
            await session.Maintain(start.AddMinutes(4));
            require(File.Exists(deleted)&&session.Markers.States.Single(s=>s.Type==Bait.Wallet).Armed,"missing owned decoy replaced when opted in");
            require(File.ReadAllText(edited)=="changed by fixture"&&!session.Markers.States.Single(s=>s.Type==Bait.Notes).Armed,
                "never replace altered decoy during recovery");
            session.Configure(session.Settings with {Monitoring=false,ResumeAt=start.AddMinutes(15)});
            require(!session.DownloadEvents&&!session.Settings.Active,"pause stops watchers");
            await session.Maintain(start.AddMinutes(14));
            require(!session.Settings.Active&&session.Settings.ResumeAt!=null,"no premature resume");
        }
        using(var reopened=new GuardSession(root,true,inbox){FixtureProvider=Quiet})
        {
            reopened.Begin();
            require(!reopened.Settings.Active&&reopened.LastCheck?.Passed==true,"automatic check and scheduled pause persist");
            await reopened.Maintain(start.AddMinutes(16));
            require(reopened.Settings.Active&&reopened.Settings.ResumeAt==null&&reopened.DownloadEvents,"automatic resume across restart");
            reopened.Configure(reopened.Settings with {Mode=Preset.Observe});
            var observed=await reopened.Exercise();
            require(observed.Passed&&observed.Held==null&&observed.Restored==null,"Observe runs detection only");
            reopened.Configure(reopened.Settings with {Monitoring=false});
            await reopened.Maintain(start.AddDays(2));
            require(!reopened.Settings.Active,"indefinite pause survives automated maintenance");
            reopened.Reset();
        }
    }
}
