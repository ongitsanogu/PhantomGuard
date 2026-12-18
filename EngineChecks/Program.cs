using PhantomGuard.Guard;
if(args is ["--launch-lab"])return LaunchChecks.Lab();
if(args is ["--running-download"])return RunningDownloadChecks.Run();
if(args is ["--launch-evidence"])return LaunchChecks.Run();
if(args is ["--reader-recovery"])return ReaderRecovery.Run();
if(args is ["--throughput"])return await Throughput.Run();
var folder=Path.Combine(AppContext.BaseDirectory,"fixture");
if(args.Length==2 && args[0]=="--read-test")
    return Probe.ReadProbe(folder,args[1]) ? 0 : 1;
Directory.CreateDirectory(folder);
if(args is ["--provider-check"])
{
    var plain=Path.Combine(folder,"benign-"+Guid.NewGuid().ToString("N")+".txt");
    File.WriteAllText(plain,"PhantomGuard plain text integration check.");
    var status=await Task.Run(Defender.Status).WaitAsync(TimeSpan.FromSeconds(15));
    Console.WriteLine("Defender status: "+status.Note+" / "+status.Definitions);
    var quick=await Defender.ReviewOnly(plain,null,null);
    Console.WriteLine(quick.AsText());
    if(quick is not {Quick:true,ExitCode:null,Outcome:ScanOutcome.NoDetectionReported,Provider:"No detection"})return 1;
    var result=await Defender.RunScan(plain,null,false);
    Console.WriteLine(result.AsText());
    if(result is not {ExitCode:0,Outcome:ScanOutcome.NoDetectionReported,Provider:"No detection"})return 1;
    // Test a real provider and filesystem with known, inert text only. Never
    // accept a path or sample from the caller.
    string testRoot=Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,"..","provider-"+Guid.NewGuid().ToString("N")));
    string inbox=Path.Combine(testRoot,"fixture");
    Directory.CreateDirectory(inbox);
    var isolated=new Vault(testRoot,inbox);
    string held=Path.Combine(inbox,"example.txt");
    File.Copy(plain,held);
    var inspected=FileReview.Read(held,isolated);
    if(inspected.Antivirus!=BufferVerdict.NoDetection)return 1;
    isolated.Isolate(inspected.File);
    var onEvent=new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
    string copy=Path.Combine(inbox,"same-text.msi");
    using(var watcher=new DownloadWatch(inbox,(_,_,title,detail)=>onEvent.TrySetResult(title+" "+detail),vault:isolated,canHold:()=>true))
    {
        watcher.Start();
        File.Copy(plain,copy);
        string message=await onEvent.Task.WaitAsync(TimeSpan.FromSeconds(15));
        Console.WriteLine(message);
        if(!message.StartsWith("Download quarantined")||!message.Contains("Exact match")||File.Exists(copy))return 1;
    }
    var heldItems=isolated.Items();
    if(heldItems.Count!=2)return 1;
    isolated.Resolve(heldItems.Single(i=>i.MatchCopies),true);
    if(File.ReadAllText(held)!=File.ReadAllText(plain))return 1;
    Console.WriteLine("Verified manual restore of plain text after automatic copy isolation.");
    return 0;
}
void Require(bool ok,string description)
{
    if(!ok) throw new Exception("FAILED: "+description);
    Console.WriteLine("OK: "+description);
}
using var store=new Journal(folder);
ReaderRecovery.Run();
LaunchChecks.Run();
RunningDownloadChecks.Run();
store.Clear();
var test=await Probe.Run(folder);
Console.WriteLine(test.Summary);
Require(test.Cleaned,"Removed the synthetic test marker");
Require(test.Access && test.Change,"Observed helper access and write notification");
Require(!Probe.ReadProbe(folder,"../wrong"),"Reject non-token input");
var now=new Entry(DateTimeOffset.Now,Kind.Test,Level.Info,"Reader's test","Unicode ✓");
store.Add(now);
store.Add(now with { When=now.When.AddDays(-40) });
store.Prune(30);
Require(store.Get().Single()==now,"SQLite event roundtrip and expiry");
var sandbox=Path.Combine(folder,Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(sandbox);
var settings=new Preference {Configured=true};
var alerts=new System.Collections.Concurrent.ConcurrentQueue<string>();
using(var markers=new Decoys(sandbox,(_,_,title,_)=>alerts.Enqueue(title)))
{
    var directory=GuardPaths.Folder(Location.Private,sandbox);
    Directory.CreateDirectory(directory);
    var unrelated=Path.Combine(directory,Decoys.FileName(Bait.Notes));
    File.WriteAllText(unrelated,"Keep this unrelated test file");
    markers.Start(settings);
    Require(markers.Owned==2 && markers.States.Count(s=>s.Armed)==2,"Skipped unrelated file");
    var first=Path.Combine(directory,Decoys.FileName(Bait.Wallet));
    var second=Path.Combine(directory,Decoys.FileName(Bait.Passwords));
    await File.ReadAllTextAsync(first);
    await File.ReadAllTextAsync(second);
    await Task.Delay(3200);
    Require(alerts.Contains("Several decoys accessed"),"Grouped conflicting access to two markers");
    Require(markers.States.Count(s=>s.Armed)==2,"Rearmed after access");
    File.Delete(second);
    await Task.Delay(350);
    markers.RepairMissing(settings);
    Require(File.Exists(second)&&markers.States.Count(s=>s.Armed)==2,"Restored only missing test marker");
    File.WriteAllText(first,"Replacement for the fixture");
    await Task.Delay(700);
    Require(alerts.Contains("Decoy changed"),"Reported change");
    var cleaned=markers.Cleanup();
    Require(cleaned.Removed==1 && cleaned.Preserved==1,"Selective cleanup");
    Require(!File.Exists(second) && File.ReadAllText(first)=="Replacement for the fixture" &&
        File.ReadAllText(unrelated)=="Keep this unrelated test file","Preserved changed and existing files");
}
var storeRoot=Path.Combine(folder,Guid.NewGuid().ToString("N"));
using(var runtime=new GuardSession(storeRoot,true))
{
    runtime.Configure(new Preference { Configured=true, StartWithWindows=false });
    Require(runtime.Markers.States.Count(s=>s.Armed)==3,"Start all synthetic markers in test folder");
    runtime.Log(Kind.Test,Level.Info,"unknown-private-name","user-name-sensitive");
    Require(!runtime.Diagnostics().Contains("private-name")&&!runtime.Diagnostics().Contains("user-name"),"No individual event text in diagnostics");
    runtime.Configure(runtime.Settings with {Mode=Preset.Observe,Days=7,Monitoring=false});
    Require(!runtime.Markers.WatchingChanges&&runtime.Markers.States.Length==0,"Pause releases monitors");
}
using(var runtime=new GuardSession(storeRoot,true))
{
    Require(!runtime.Settings.Active && runtime.Settings.Mode==Preset.Observe && runtime.Settings.Days==7,"Preferences persist across launch");
    runtime.Configure(runtime.Settings with {Monitoring=true,Decoys=[Bait.Wallet]});
    Require(runtime.Markers.Owned==1 && runtime.Markers.States.Single().Armed,"Selective inventory update");
    Require(runtime.Reset().Removed==1&&!runtime.Settings.Configured,"Reset all remaining fixture markers");
}
Require(WindowsSignals.Result(1116)?.Item1==Level.Warning && WindowsSignals.Result(1117)!=null && WindowsSignals.Result(1)==null,"Defender event mapping");
string sample="<Event><EventData><Data Name='ObjectName'>C:\\Fixture\\Wallet backup.txt</Data><Data Name='AccessMask'>0x1</Data><Data Name='ProcessName'>C:\\Fixture\\Proof.exe</Data></EventData></Event>";
Require(WindowsSignals.Reader(sample)?.Item3.StartsWith("Proof.exe")==true && WindowsSignals.Reader(sample.Replace("0x1","0x2"))==null,"Audit record read vs write and process basename");
// Codec tests use only in-memory invented bytes, never a file from Downloads.
var bytes=System.Security.Cryptography.RandomNumberGenerator.GetBytes(256);
using var buffer=new MemoryStream();
var key=Guid.NewGuid();
Vault.Pack(buffer,key,"synthetic.txt",bytes,null);
buffer.Position=0;
var meta=Vault.ReadHeader(buffer,key);
Require(Vault.ReadData(buffer,meta).SequenceEqual(bytes),"Current user encrypted envelope roundtrip in memory");
var tamper=buffer.ToArray();
tamper[^1]^=1;
using var bad=new MemoryStream(tamper);
bool rejected=false;
try { Vault.ReadData(bad,Vault.ReadHeader(bad,key)); }
catch(System.Security.Cryptography.CryptographicException) { rejected=true; }
catch(InvalidDataException) { rejected=true; }
Require(rejected,"Reject damaged envelope");
Require(DownloadWatch.Classify(0,32768)==BufferVerdict.Malware && DownloadWatch.Classify(0,16384)==BufferVerdict.Policy,"Windows provider detection and policy results");
Require(DownloadWatch.Classify(-1,32768)==BufferVerdict.Unavailable && DownloadWatch.Classify(0,1)==BufferVerdict.NoDetection,"Provider failures are never treated as success");
Require(!DownloadWatch.Eligible("ordinary.txt")&&!DownloadWatch.Eligible("something.exe.partial")&&DownloadWatch.Eligible("Demo.EXE"),"Download file type selection");
var downloadFolder=Path.Combine(folder,Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(downloadFolder);
var completed=new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
int calls=0;
using(var watcher=new DownloadWatch(downloadFolder,(_,level,_,_)=>completed.TrySetResult(level==Level.Warning),(data,name)=>{
    Interlocked.Increment(ref calls);
    return BufferVerdict.Malware;
}))
{
    watcher.Start();
    File.WriteAllText(Path.Combine(downloadFolder,"ordinary.txt"),"test only");
    File.WriteAllText(Path.Combine(downloadFolder,"incomplete.part"),"inert fixture");
    File.Move(Path.Combine(downloadFolder,"incomplete.part"),Path.Combine(downloadFolder,"check.msi"));
    Require(await completed.Task.WaitAsync(TimeSpan.FromSeconds(9))&&calls==1,"New download notification with injected test verdict");
}
var localShortcut=Path.Combine(sandbox,"startup-format-check.lnk");
Login.WriteLink(localShortcut,Environment.ProcessPath!);
Require(Login.Matches(localShortcut,Environment.ProcessPath!)&&!Login.Matches(localShortcut,"unrelated"),"Shortcut format roundtrip inside test folder only");
var target=Environment.ProcessPath!;
var alt=Path.Combine(sandbox,Path.GetFileName(target));
File.Copy(target,alt);
Require(Login.Inspect(localShortcut,alt).State==StartupState.OtherCopy,"Identify a shortcut to another portable copy");
try{Login.Set(localShortcut,alt,true);throw new Exception("Transfer should require explicit choice");}
catch(IOException){}
Require(Login.Matches(localShortcut,target),"Do not replace an older copy without confirmation");
Login.Set(localShortcut,alt,true,target);
Require(Login.Matches(localShortcut,alt),"Switch the test shortcut to the selected copy");
Login.Set(localShortcut,target,false);
Require(Login.Matches(localShortcut,alt),"Ignore another copy when disabling startup");
Login.Set(localShortcut,alt,false);
Require(!File.Exists(localShortcut),"Remove only the matching test shortcut");
var conflict=Path.Combine(sandbox,"foreign.lnk");
Login.WriteLink(conflict,Path.Combine(sandbox,"Other.exe"));
Require(Login.Inspect(conflict,target).State==StartupState.Conflict,"Distinguish a conflicting shortcut");
try{Login.Set(conflict,target,true);throw new Exception("Foreign link was replaced");}
catch(IOException){}
Require(Login.Matches(conflict,Path.Combine(sandbox,"Other.exe")),"Preserve conflicting file");
var launchFixture=Path.Combine(folder,Guid.NewGuid().ToString("N"));
using(var pending=new GuardSession(launchFixture,true))
{
    pending.Configure(new Preference{StartupChosen=true,StartWithWindows=true,StartInTray=false});
    Require(!pending.Settings.Active&&pending.Startup.State==StartupState.Registered,"Enable sign-in without setting up monitoring");
}
using(var saved=new GuardSession(launchFixture,true))
{
    Require(saved.Settings.WantsStartup&&!saved.Settings.StartInTray&&saved.Startup.State==StartupState.Registered,"Startup preferences persist on reopen");
    saved.Reset();
    Require(saved.Startup.State==StartupState.Missing,"Disable pre-setup startup on reset");
}
Require(Templates.All.Count==28&&Templates.All.All(t=>Templates.Get(t.Type)==t)&&
    Templates.All.Select(t=>t.File).Distinct(StringComparer.OrdinalIgnoreCase).Count()==28,"28 distinct, stable file templates");
foreach(var item in Templates.All.Where(t=>t.Family=="Sessions"))
{
    var demo=new Marker(item.Type,Location.Private,Guid.NewGuid(),"test");
    string sampleText=System.Text.Encoding.UTF8.GetString(Templates.Contents(demo));
    Require(sampleText.Contains("Synthetic PhantomGuard marker")&&sampleText.Contains(demo.Token.ToString("N"))&&
        (sampleText.Contains("[removed]")||sampleText.Contains("[revoked]")||sampleText.Contains("expired")),"Synthetic "+item.File);
}
var wideRoot=Path.Combine(folder,Guid.NewGuid().ToString("N"));
static async Task<bool> WaitForCoverage(Decoys markers)
{
    for(int attempt=0;attempt<60;attempt++)
    {
        if(markers.States.Count(s=>s.Armed)==Templates.All.Count)return true;
        await Task.Delay(100);
    }
    foreach(var item in markers.States.Where(s=>!s.Armed))
        Console.WriteLine($"{item.FileName} • {item.Note}");
    return false;
}
var wide=new Preference{Configured=true,StartWithWindows=false,Decoys=Templates.Full(),Threshold=3,MinimalHistory=true};
using(var runtime=new GuardSession(wideRoot,true))
{
    var started=System.Diagnostics.Stopwatch.StartNew();
    runtime.Configure(wide);
    Require(await WaitForCoverage(runtime.Markers),"Armed all 28 markers");
    Console.WriteLine($"First configuration including 28 file creations took {started.ElapsedMilliseconds} ms");
    var path=GuardPaths.Folder(Location.Private,wideRoot);
    var seed=Path.Combine(path,"seedphrase.txt");
    string words=await File.ReadAllTextAsync(seed);
    Require(words.Contains("[missing]")&&words.Contains("Synthetic PhantomGuard marker"),"Seed placeholder is explicitly incomplete");
    await File.ReadAllTextAsync(Path.Combine(path,"mnemonic.txt"));
    await Task.Delay(150);
    Require(!runtime.Events.Get().Any(e=>e.Title=="Several decoys accessed"),"Three-file threshold ignores two");
    using var json=System.Text.Json.JsonDocument.Parse(await File.ReadAllTextAsync(Path.Combine(path,"accounts.json")));
    for(int i=0;i<30&&!runtime.Events.Get().Any(e=>e.Title=="Several decoys accessed");i++)await Task.Delay(100);
    Require(await WaitForCoverage(runtime.Markers),"Rearmed all markers on demand");
    Require(runtime.Events.Get().Any(e=>e.Title=="Several decoys accessed"&&e.Detail.StartsWith("Details omitted")),"Grouped three accesses and omitted private details");
    runtime.Configure(wide with {LoginSeconds=120,Mode=Preset.Strict,GroupSeconds=60,WarningsOnly=true});
    Require(runtime.Markers.States.Count(s=>s.Armed)==28,"Rule-only change preserves coverage");
    foreach(var invalid in new[]{wide with {Threshold=1},wide with {CheckReaders=true},wide with {LoginSeconds=0},wide with {Decoys=[Bait.Wallet,Bait.Wallet]}})
    {
        try{runtime.Configure(invalid);throw new Exception("Invalid preferences accepted");}
        catch(InvalidDataException){}
    }
    Require(runtime.Settings.LoginSeconds==120,"Invalid settings leave current policy intact");
}
using(var reopened=new GuardSession(wideRoot,true))
{
    var file=GuardPaths.Folder(Location.Private,wideRoot);
    using(var temporaryLock=File.Open(Path.Combine(file,"cookies.txt"),FileMode.Open,FileAccess.Read,FileShare.None))
    {
        reopened.Begin();
        Require(reopened.Markers.States.Any(s=>s.Type==Bait.CookieText&&!s.Armed),"Busy cookie decoy is marked unavailable");
    }
    Require(reopened.Settings.WarningsOnly&&reopened.Settings.GroupSeconds==60&&await WaitForCoverage(reopened.Markers),"Full inventory and custom policy survive restart");
    foreach(var name in new[]{"cookies.txt","discordtoken.txt"})
    {
        var path=Path.Combine(GuardPaths.Folder(Location.Private,wideRoot),name);
        var marker=Templates.All.Single(t=>t.File==name);
        string body=await File.ReadAllTextAsync(path);
        Require(body.Contains("Synthetic PhantomGuard marker"),"Opened inert "+name);
        for(int i=0;i<30&&!reopened.Events.Get().Any(e=>e.Title==marker.Label+" access");i++)await Task.Delay(100);
        Require(reopened.Events.Get().Any(e=>e.Title==marker.Label+" access"),"Observed access to "+name);
    }
    Require(await WaitForCoverage(reopened.Markers),"Rearmed session decoys");
    reopened.Configure(reopened.Settings with {Decoys=Templates.Starter()});
    Require(reopened.Markers.Owned==3&&Directory.GetFiles(GuardPaths.Folder(Location.Private,wideRoot)).Length==3,"Switch back to starter set");
    Require(reopened.Reset().Removed==3,"Remove remaining starter files");
}
var correlate=new ReaderReview();
var time=DateTime.UtcNow;
var reader=new ReaderId(1234,time.AddMinutes(-1).Ticks,"Example.exe");
var rules=new Preference();
Require(correlate.Add(reader,Bait.Wallet,time,rules)==0&&correlate.Add(reader,Bait.Mnemonic,time,rules)==0,"Two wallet markers alone cannot trigger a cross-group review");
Require(correlate.Add(reader with {Started=reader.Started+1},Bait.Logins,time,rules)==0,"Do not combine reused process IDs");
Require(correlate.Add(reader,Bait.Logins,time.AddSeconds(1),rules)==3,"Correlate the same app across groups");
Require(correlate.Add(reader,Bait.Finance,time.AddSeconds(2),rules)==0,"Suppress repeat snapshots in the same interval");
Require(correlate.Add(reader,Bait.Savings,time.AddSeconds(62),rules)==0,"Expired evidence cannot trigger review");
correlate.Reset();
Require(correlate.Add(reader,Bait.CookieArchive,time.AddSeconds(3),rules)==0&&
    correlate.Add(reader,Bait.Mnemonic,time,rules)==2,"Keep valid cross-group evidence when events arrive out of order");
var query=System.Xml.Linq.XElement.Parse(ReaderReview.Query(Templates.All.Select(t=>@"C:\Test&Data\"+t.File)));
Require(query.Descendants("Select").Count()==6&&query.Value.Contains("mnemonic.txt")&&query.Value.Contains("discordtoken.txt"),"Split full inventory into small Windows event selectors");
var read=ReadEvent.Parse(sample.Replace("<EventData>","<EventData><Data Name=\"ProcessId\">0x4d2</Data>"),time);
Require(read?.Pid==1234&&read.Display=="Proof.exe","Parse process identity from an audit fixture");
const string scanPath=@"C:\Test\notes.zip";
const string recordXml="""
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><EventData>
      <Data Name="Threat Name">Example:Win32/Fixture</Data>
      <Data Name="Severity Name">High</Data>
      <Data Name="Detection ID">{sample}</Data>
      <Data Name="Path">file:_C:\Test\notes.zip</Data>
      <Data Name="Action Name">Quarantine</Data>
      <Data Name="Error Code">0x00000000</Data>
    </EventData></Event>
    """;
var detected=Defender.MatchEvent(1116,recordXml,scanPath);
var action=Defender.MatchEvent(1117,recordXml,scanPath);
Require(detected?.Threat=="Example:Win32/Fixture"&&detected.Action==""&&action?.Action=="Quarantine","Parse matching Defender events and distinguish actions");
Require(Defender.MatchEvent(1116,recordXml,@"C:\Other\notes.zip")==null&&
        Defender.MatchEvent(1116,recordXml,@"C:\Test\notes")==null,"Do not attribute other files or path prefixes");
Require(Defender.MatchEvent(1116,recordXml.Replace("file:_","containerfile:_").Replace("notes.zip","notes.zip->inside.exe"),scanPath)!=null,"Match container detection");
ScanReport Report(int? exit,bool complete,bool unchanged,params ScanEvent[] hits)=>
    Defender.Describe("notes.zip",5120,1421,exit,new ScanEvents(complete,hits.ToList()),unchanged);
var threat=Report(0,true,false,action!,detected!);
Require(threat.Outcome==ScanOutcome.Detection&&threat.Priority==Level.Warning&&threat.Findings.Length==1&&
        threat.Findings[0].Action=="Quarantine","A successful remediation still reports a detection");
Require(threat.AsText().Contains("notes.zip")&&threat.AsText().Contains("Quarantine")&&!threat.AsText().Contains(@"C:\"),"Local report export includes result without full path");
Require(Report(0,true,true).Outcome==ScanOutcome.NoDetectionReported,"Completed scan with no matching events");
Require(Report(0,true,true).Priority==Level.Review,"a missing detection never gets an all-clear");
Require(FileReview.Analyze("invoice.pdf.exe","fixture"u8,out bool runnable)!=null&&runnable,"warn about disguised program");
Require(FileReview.Analyze("example.exe","MZ sample TcpClient CopyFromScreen"u8,out _)?.Contains("remote access")==true,"correlated remote access indicators");
Require(FileReview.Analyze("example.exe","MZ sample TcpClient"u8,out _)==null,"networking alone is not a remote access warning");
Require(FileReview.Analyze("photo.jpg","MZ fixture"u8,out _)!=null,"image extension with executable header");
var manual=Path.Combine(Vault.Inbox,"example.exe");
var pick=new Candidate(manual,"id",5120,0,"hash");
var sampleReview=new FileReview(pick,BufferVerdict.NoDetection,false,null,true);
ScanReport Combined(FileReview? r,bool same=true)=>Defender.Combine(Report(0,true,true),r,same);
Require(Combined(sampleReview).Outcome==ScanOutcome.Review&&Combined(sampleReview).Selection==pick,"runnable with no hit still requires review");
Require(Combined(sampleReview,false).Selection==null&&Combined(sampleReview,false).Outcome==ScanOutcome.Unverified,"changed files cannot be held from the report");
Require(Combined(null).Outcome==ScanOutcome.Unverified&&Combined(sampleReview with {Antivirus=BufferVerdict.Unavailable}).Outcome==ScanOutcome.Unverified,"incomplete second scan never reports success");
Require(Combined(sampleReview with {Match=true}).Outcome==ScanOutcome.QuarantineMatch,"manual rule overrides missing detection");
Require(Combined(sampleReview with {Antivirus=BufferVerdict.Malware}).Outcome==ScanOutcome.Detection,"AMSI detection overrides missing Defender log");
Require(Defender.Combine(threat,sampleReview,true).Outcome==ScanOutcome.Detection,"negative AMSI cannot override a Defender detection");
Require(!(sampleReview with {Antivirus=BufferVerdict.Policy}).Hold&&!(sampleReview with {Concern="test"}).Hold,"policy and heuristic warnings are not malware");
Require(!(settings with {Downloads=true}).CanQuarantine&&(settings with {Downloads=true,AutoQuarantine=true}).CanQuarantine,"automatic action needs opt-in");
Require(!(settings with {Downloads=true,AutoQuarantine=true,Mode=Preset.Observe}).CanQuarantine,"observe disables automatic action");
var privateRoot=Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,"..","hold-"+Guid.NewGuid().ToString("N")));
var privateDownloads=Path.Combine(privateRoot,"fixture");
Directory.CreateDirectory(privateDownloads);
var holds=new Vault(privateRoot,privateDownloads);
var original=Path.Combine(privateDownloads,"inert.msi");
File.WriteAllText(original,"plain text fixture only");
var firstReview=FileReview.Read(original,holds,(_,_)=>BufferVerdict.NoDetection);
Require(firstReview.Match==false&&firstReview.StillMatches(),"read and fingerprint an inert file");
File.WriteAllText(original,"plain text fixture ONLY");
File.SetLastWriteTimeUtc(original,new DateTime(firstReview.File.LastWrite,DateTimeKind.Utc));
Require(!firstReview.StillMatches(),"detect changed bytes with same size and timestamp");
try{holds.Isolate(firstReview.File,true);throw new Exception("Stale content moved");}catch(IOException){}
Require(File.Exists(original)&&holds.Items().Count==0,"refuse stale content before quarantine");
var approved=FileReview.Read(original,holds,(_,_)=>BufferVerdict.NoDetection);
holds.Isolate(approved.File);
var manualItem=holds.Items().Single();
Require(!File.Exists(original)&&manualItem.IsReadable&&holds.Matches(approved.File.Digest!)==true,"real fixture encrypted and held for exact matching");
{
    int readerScans=0;
    BufferVerdict CountScan(byte[] bytes,string name){readerScans++;return BufferVerdict.NoDetection;}
    var same=Path.Combine(privateDownloads,"reader-copy.msi");
    File.WriteAllText(same,"plain text fixture ONLY");
    var fast=FileReview.ForReader(same,holds,CountScan);
    Require(readerScans==0&&fast is {Match:true,Hold:true,Runnable:true,Partial:true,Antivirus:BufferVerdict.Unavailable}
        &&fast.StillMatches(),"reader exact match is actionable without claiming antivirus completion");
    Require(FileReview.Read(same,holds,CountScan).Antivirus==BufferVerdict.NoDetection&&readerScans==1,"ordinary scans still check a known match");
    File.WriteAllText(same,"plain text fixture only");
    Require(!fast.StillMatches()&&!FileReview.ForReader(same,holds,CountScan).Hold&&readerScans==2,"changed reader needs a new verdict");
    Require(FileReview.ForReader(same,holds,(_,_)=>BufferVerdict.Malware).Hold,"reader without a match still accepts a malware verdict");
    File.Delete(same);
}
async Task<string> WatchFixture(string name,string content,BufferVerdict verdict,bool enabled=true)
{
    var notified=new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
    using var watch=new DownloadWatch(privateDownloads,(_,_,title,_)=>notified.TrySetResult(title),(_,_)=>verdict,holds,()=>enabled);
    watch.Start();
    File.WriteAllText(Path.Combine(privateDownloads,name),content);
    return await notified.Task.WaitAsync(TimeSpan.FromSeconds(10));
}
Require(await WatchFixture("renamed.exe","plain text fixture ONLY",BufferVerdict.NoDetection)=="Download quarantined"&&
    !File.Exists(Path.Combine(privateDownloads,"renamed.exe")),"watcher actually isolates a renamed copy even without an antivirus detection");
Require(await WatchFixture("normal.msi","different",BufferVerdict.NoDetection)=="Download checked"&&
    File.Exists(Path.Combine(privateDownloads,"normal.msi")),"leave unrelated files alone");
Require(await WatchFixture("review.msi","plain",BufferVerdict.Malware,false)=="Download flagged"&&
    File.Exists(Path.Combine(privateDownloads,"review.msi")),"alert only when automatic quarantine disabled");
Require(await WatchFixture("example.msi","inert demo",BufferVerdict.Malware)=="Download quarantined"&&
    !File.Exists(Path.Combine(privateDownloads,"example.msi")),"injected provider detection moves exactly one inert file");
Require(await WatchFixture("policy.msi","plain",BufferVerdict.Policy)=="Download flagged"&&
    File.Exists(Path.Combine(privateDownloads,"policy.msi")),"policy alone never moves a file");
Require(await WatchFixture("warning.pdf.exe","plain",BufferVerdict.NoDetection)=="Review download"&&
    File.Exists(Path.Combine(privateDownloads,"warning.pdf.exe")),"warning signs alone never move a file");
File.WriteAllText(original,"unrelated");
try{holds.Resolve(manualItem,true);throw new Exception("Overwrote restore destination");}catch(IOException){}
Require(File.ReadAllText(original)=="unrelated"&&holds.Matches(approved.File.Digest!)==true,"restore conflict preserves both files");
File.Move(original,original+".existing");
holds.Resolve(manualItem,true);
Require(File.ReadAllText(original)=="plain text fixture ONLY"&&holds.Matches(approved.File.Digest!)==false,"restore removes rule despite automatic copies");
var slow=Path.Combine(privateDownloads,"slow.msi");
var slowDone=new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
var fastDone=new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
using(var watch=new DownloadWatch(privateDownloads,(_,_,title,detail)=>{
    if(detail.StartsWith("slow.msi"))slowDone.TrySetResult(title=="Download checked");
    if(detail.StartsWith("fast.msi"))fastDone.TrySetResult(title=="Download checked");
},(_,_)=>BufferVerdict.NoDetection,holds,()=>true))
{
    watch.Start();
    using(var writer=new FileStream(slow,FileMode.CreateNew,FileAccess.Write,FileShare.None))
    {
        writer.Write(bytes);
        writer.Flush(true);
        await Task.Delay(750);
        File.WriteAllText(Path.Combine(privateDownloads,"fast.msi"),"plain");
        Require(await fastDone.Task.WaitAsync(TimeSpan.FromSeconds(8))&&!slowDone.Task.IsCompleted,"busy downloads do not stall later arrivals");
        writer.Write(bytes);
    }
    Require(await slowDone.Task.WaitAsync(TimeSpan.FromSeconds(8)),"busy download checked after close");
}
Require(Report(0,false,true).Outcome==ScanOutcome.Unverified&&Report(0,true,false).Outcome==ScanOutcome.Unverified,"Missing log or changed file never gets a clean verdict");
Require(Report(2,true,true).Priority==Level.Review&&Report(2,true,true,detected!).Priority==Level.Warning,"Exit code two needs corroboration");
Require(Report(4,true,true).Outcome==ScanOutcome.Incomplete&&Report(null,true,true).Outcome==ScanOutcome.Incomplete,"Error and timeout are incomplete");
Require(Report(2,true,true,Defender.MatchEvent(1118,recordXml,scanPath)!).Findings[0].Action.StartsWith("Action failed"),"Failed remediation is distinct from quarantine");
Require(Report(0,true,true,Defender.MatchEvent(1117,recordXml.Replace("Quarantine","Allow"),scanPath)!).Findings[0].Action=="Allow","Allow is not described as removal");
var logRoot=Path.Combine(folder,Guid.NewGuid().ToString("N"));
var unavailable=await Defender.Scan(Path.Combine(folder,Guid.NewGuid().ToString("N")+".missing"));
Require(unavailable.Outcome==ScanOutcome.Incomplete&&unavailable.ExitCode==null,"Unavailable file returns a report before invoking Defender");
using(var logSession=new GuardSession(logRoot,true))
{
    var exportPath=Path.Combine(logRoot,"scan.txt");
    threat.SaveText(exportPath);
    Require(File.ReadAllText(exportPath)==threat.AsText(),"Scan report saved as text");
    try {unavailable.SaveText(exportPath);throw new Exception("Report overwrote existing file");}
    catch(IOException){}
    Require(File.ReadAllText(exportPath)==threat.AsText(),"Existing export preserved");
    logSession.RecordScan(threat);
    Require(logSession.Events.Get().Single().Report?.AsText()==threat.AsText(),"Scan report roundtrips through local history");
    logSession.RecordScan(Combined(sampleReview));
    var historical=logSession.Events.Get().First().Report!;
    Require(historical.Selection==null&&historical.Provider=="No detection"&&!historical.AsText().Contains(Vault.Inbox),"no retained path or action in saved reports");
    logSession.Configure(logSession.Settings with {MinimalHistory=true});
    logSession.RecordScan(threat);
    var minimal=logSession.Events.Get().First();
    Require(minimal.Report==null&&!minimal.Detail.Contains("notes.zip")&&minimal.Level==Level.Warning,"Minimal history removes file and threat details");
    Require(!logSession.Diagnostics().Contains("notes.zip"),"No file report details in diagnostics");
}
await AutomationChecks.Run(Require);
return 0;
