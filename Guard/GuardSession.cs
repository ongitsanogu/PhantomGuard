// SPDX-License-Identifier: GPL-3.0-only
using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace PhantomGuard.Guard;

public sealed partial class GuardSession : IDisposable
{
    public static readonly string Version=typeof(GuardSession).Assembly.GetName().Version!.ToString(3);
    public static readonly string Edition=Version+" preview";
    readonly object gate=new();
    readonly string config;
    string? recoverSettings;
    public bool RecoveryNeeded=>recoverSettings!=null||Markers.RecoveryNeeded;
    readonly WindowsSignals signals;
    DownloadWatch? downloads;
    readonly Timer schedule;
    readonly bool fixture;
    string StartupPath=>fixture?Path.Combine(Root,Login.LinkName):Login.Shortcut;
    public StartupInfo Startup=>Login.Inspect(StartupPath,Environment.ProcessPath!);
    volatile bool disposed;
    int refresh;
    DateTimeOffset nextHealth,nextRecovery,nextLogin,nextWindows,nextPrune;
    readonly string? fixtureInbox;
    internal Func<byte[],string,BufferVerdict>? FixtureProvider { get; init; }
    volatile Preference current;
    public Preference Settings=>current;
    public string Root {get;}
    public Decoys Markers {get;}
    public Journal Events {get;}
    public Vault Vault {get;}
    public Health Antivirus {get;private set;} =new(null,"Not checked",default);
    public bool DefenderEvents=>signals.DefenderListening;
    public bool LoginEvents=>signals.LoginListening;
    public bool AuditEvents=>signals.AuditListening;
    public bool DownloadEvents=>downloads?.Enabled==true;
    public bool? StandardDownloads {get;private set;}
    bool locationReported;
    public DownloadProgress Downloads=>downloads?.Progress??DownloadProgress.Off;
    public bool CheckRecent()=>downloads?.Sweep(true)==true;
    public Task<ScanReport> QuickCheck(string file,Candidate? expected=null)=>
        Defender.ReviewOnly(file,Vault,fixture?FixtureProvider:null,expected);
    readonly Dictionary<string,string> issues=new(StringComparer.Ordinal);
    volatile string? problem;
    public string? Issue=>problem;
    void SetIssue(string source,string? message)
    {
        lock(gate)
        {
            if(message==null)issues.Remove(source);
            else issues[source]=message;
            problem=issues.Count==0?null:string.Join(" ",issues.Values);
        }
    }
    volatile bool writeError;
    public bool StorageFault=>writeError||Events.Temporary;
    public event Action<Entry>? Recorded;
    public event Action? Changed;

    public GuardSession():this(GuardPaths.Profile,false) {}
    internal GuardSession(string folder,bool test,string? testInbox=null)
    {
        Root=folder;
        fixture=test;
        if(testInbox!=null&&(!test||!GuardPaths.IsUnder(testInbox,folder)))throw new ArgumentException("Expected a private test folder.");
        fixtureInbox=testInbox;
        StandardDownloads=fixture?true:Vault.StandardDownloads();
        GuardPaths.EnsureFolder(folder);
        config=Path.Combine(folder,"preferences.json");
        try {current=LocalData.Read(config,new Preference());Validate(current);}
        catch(Exception ex) when(ex is JsonException or InvalidDataException)
        {
            recoverSettings=LocalData.RecoveryStamp(config);
            current=new Preference{Monitoring=false,StartWithWindows=false,StartupChosen=true,MinimalHistory=true};
        }
        Vault=new Vault(folder,Inbox);
        Markers=new Decoys(folder,Log);
        if(Markers.RecoveryNeeded)current=current with {Configured=false,Monitoring=false,ResumeAt=null,StartupChosen=true};
        Events=new Journal(folder);
        if(!RecoveryNeeded)try {Events.Prune(current.Days);}catch(IOException){writeError=true;}
        Markers.Changed+=()=>Changed?.Invoke();
        signals=new WindowsSignals((kind,level,title,detail)=>{
            if(kind==Kind.Defender)Interlocked.Exchange(ref requestHealth,1);
            Log(kind,level,title,detail);
        });
        ReadLastCheck();
        schedule=new Timer(state=>{_=Maintain(DateTimeOffset.UtcNow);},null,Timeout.Infinite,Timeout.Infinite);
    }

    static void Validate(Preference p)
    {
        if(p.Decoys==null || p.Decoys.Length>Templates.All.Count || p.Decoys.Any(b=>!Enum.IsDefined(b)) ||
            p.Threshold is not (2 or 3 or 5) || p.GroupSeconds is not (15 or 30 or 60) ||
            p.LoginSeconds is not (15 or 45 or 120) || p.Cooldown is not (10 or 20 or 60) ||
            (p.CheckReaders&&!p.Audit) ||
            p.Decoys.Distinct().Count()!=p.Decoys.Length || p.Days is not (7 or 30 or 90) ||
            !Enum.IsDefined(p.Mode) || !Enum.IsDefined(p.Place))
            throw new InvalidDataException("Invalid preferences. No changes were made.");
    }

    internal bool HasFolder=>!fixture||fixtureInbox!=null;
    string Inbox=>fixtureInbox??Vault.Inbox;

    void StartSource(Action start,string label)
    {
        try
        {
            start();
            SetIssue(label,null);
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException
            or System.ComponentModel.Win32Exception or System.Security.SecurityException or NotSupportedException)
        {
            string note=label+" unavailable. PhantomGuard will retry. Review the folder and permissions in Protection.";
            if(!issues.ContainsKey(label))Log(Kind.System,Level.Warning,"Monitoring incomplete",note);
            SetIssue(label,note);
        }
    }

    void StartDownloads()
    {
        downloads?.Dispose();downloads=null;
        if(!HasFolder||!Settings.Active||!Settings.Downloads){SetIssue("Download checks",null);return;}
        if(!fixture)StandardDownloads=Vault.StandardDownloads();
        if(StandardDownloads==false&&!locationReported)Log(Kind.Download,Level.Review,"Check your download location",
            "The Windows Downloads folder is redirected. Only the local profile’s Downloads folder is watched. View the path in Protection.");
        locationReported=StandardDownloads==false;
        StartSource(()=>{
            downloads=new DownloadWatch(Inbox,Log,fixture?FixtureProvider:null,Vault,
                ()=>!disposed&&Settings.CanQuarantine,Settings.CatchUp?Events:null,Settings.InspectArchives,
                RecordDownload,()=>Changed?.Invoke());
            downloads.Start();
        },"Download checks");
    }

    void StartWindows()
    {
        if(fixture)return;
        StartSource(()=>signals.Start(Settings,Root,Markers),"Windows events");
    }

    public void Begin()
    {
        lock(gate)
        {
            if(disposed)return;
            issues.Clear();problem=null;
            signals.Dispose();
            downloads?.Dispose();downloads=null;
            Markers.Stop();
            schedule.Change(Timeout.Infinite,Timeout.Infinite);
            if(!Settings.Active)
            {
                if(!fixture&&Settings.Configured&&Settings.ResumeAt!=null)schedule.Change(500,15_000);
                return;
            }
            if(Settings.Decoys.Length>0)StartSource(()=>Markers.Start(Settings),"Decoy monitor");
            StartWindows();
            StartDownloads();
            nextHealth=nextRecovery=nextLogin=nextWindows=nextPrune=default;
            if(!fixture)schedule.Change(800,15_000);
        }
    }

    public void Configure(Preference next,bool applyStartup=false,string? switchFrom=null)
    {
        if(next.Monitoring||!next.Configured)next=next with {ResumeAt=null};
        if(!next.Downloads)next=next.WithoutDownloads();
        if(!next.StartupWatch)next=next with {CompareSignIn=false};
        Validate(next);
        lock(gate)
        {
            ObjectDisposedException.ThrowIf(disposed,this);
            var prior=Settings;
            if(boundary!=null&&(prior.Mode!=next.Mode||!boundary.Compatible(prior,next)))
                throw new InvalidOperationException("Review and stop response in Protection before changing monitoring scope or preset.");
            bool recovering=RecoveryNeeded;
            if(recovering)
            {
                if(!next.Configured)throw new InvalidOperationException("Finish setup to save settings. The unreadable settings will be backed up first.");
                if(recoverSettings!=null)LocalData.Backup(config,recoverSettings);
                Markers.BackupInventory();
            }
            bool applyLogin=applyStartup||next.WantsStartup!=prior.WantsStartup||
                prior.Configured&&!next.Configured;
            LocalData.Save(config,next);
            try
            {
                if(applyLogin)Login.Set(StartupPath,Environment.ProcessPath!,next.WantsStartup,switchFrom);
            }
            catch
            {
                LocalData.Save(config,prior);
                if(recovering)recoverSettings=LocalData.RecoveryStamp(config);
                throw;
            }
            current=next;
            recoverSettings=null;
            if(recovering)Log(Kind.System,Level.Info,"Setup recovered","A backup of the unreadable configuration was kept in this Windows profile. Existing files were left alone.");
            bool markersChanged=prior.Place!=next.Place||!prior.Decoys.SequenceEqual(next.Decoys);
            bool downloadChanged=prior.Downloads!=next.Downloads||prior.CatchUp!=next.CatchUp||
                prior.InspectArchives!=next.InspectArchives;
            bool windowsChanged=prior.StartupWatch!=next.StartupWatch||prior.CompareSignIn!=next.CompareSignIn||prior.DefenderWatch!=next.DefenderWatch||
                prior.Audit!=next.Audit||prior.CheckReaders!=next.CheckReaders;
            bool policy=prior.Mode!=next.Mode||prior.GroupSeconds!=next.GroupSeconds||
                prior.Threshold!=next.Threshold||prior.Cooldown!=next.Cooldown;
            bool transition=prior.Active!=next.Active||prior.ResumeAt!=next.ResumeAt;
            if(markersChanged&&next.Configured&&!recovering)
            {
                try
                {
                    var (_,kept)=Markers.Cleanup(next);
                    if(kept>0)Log(Kind.Decoy,Level.Review,"Changed decoys preserved","Some markers could not be verified and were left alone.");
                }
                catch {Begin();throw;}
            }
            if(transition)Begin();
            else if(next.Active)
            {
                // A preset, UI option or reader subscription must not drop
                // the queue of downloads that have already arrived.
                if(markersChanged&&next.Decoys.Length>0)StartSource(()=>Markers.Start(next),"Decoy monitor");
                else if(markersChanged)SetIssue("Decoy monitor",null);
                else if(policy)Markers.UpdatePolicy(next);
                if(windowsChanged||markersChanged&&next.Audit)StartWindows();
                else if(policy)signals.UpdatePolicy(next);
                if(downloadChanged)StartDownloads();
                if(next.LoginSeconds!=prior.LoginSeconds)nextLogin=default;
                if(!fixture&&next.DailyTest&&!prior.DailyTest)schedule.Change(800,15_000);
            }
            if(prior.CatchUp&&!next.CatchUp)Events.ForgetChecks();
            if(prior.CompareSignIn&&!next.CompareSignIn)signals.ForgetSignIn(Root);
            if(!prior.MinimalHistory&&next.MinimalHistory)lock(recent)recent.Clear();
            if(prior.Days!=next.Days)Events.Prune(next.Days);
            if(transition||markersChanged||downloadChanged||windowsChanged||prior.AutoQuarantine!=next.AutoQuarantine||
                prior.DailyTest!=next.DailyTest||prior.RepairDecoys!=next.RepairDecoys)
                Log(Kind.System,Level.Info,next.Active?"Monitoring settings applied":"Monitoring paused",
                    next.Active?next.Mode+" preset. Check Protection for each monitor’s status.":
                    next.ResumeAt is {} until?"Scheduled to resume at "+until.LocalDateTime.ToString("g")+".":"PhantomGuard checks are off. Windows settings are unchanged.");
            else if(policy)Log(Kind.System,Level.Info,"Alert settings changed",next.Mode+" preset. Monitoring state is unchanged.");
        }
    }

    public (int Removed,int Preserved) Reset()
    {
        Configure(new Preference{Configured=false,Monitoring=false,StartWithWindows=false});
        var result=Markers.Cleanup();
        Log(Kind.System,Level.Info,"Setup reset","Monitoring stopped. Quarantine and activity are intact.");
        return result;
    }

    public void RepairMissing()
    {
        lock(gate)
        {
            try { Markers.RepairMissing(Settings);if(!fixture&&Settings.Audit)signals.Start(Settings,Root,Markers); }
            catch { Begin();throw; }
            Log(Kind.Decoy,Level.Info,"Decoy check complete","Missing markers were requested again. Review the current state of each decoy.");
        }
    }

    public void Log(Kind kind,Level level,string title,string detail)=>Record(kind,level,title,detail,null);
    public void RecordScan(ScanReport report)=>Record(Kind.Scan,report.Priority,report.Title,
        report.FileName+" • "+report.Explanation,report);
    // A recent report may offer immediate isolation without saving file paths.
    // The vault compares the complete digest and identity again on confirmation.
    readonly Queue<(DateTimeOffset When,Candidate Candidate)> recent=new();
    void ExpireSelections(DateTimeOffset now)
    {
        lock(recent)while(recent.TryPeek(out var item)&&
            (now-item.When>TimeSpan.FromHours(2)||now<item.When.AddMinutes(-5)))recent.Dequeue();
    }
    public Candidate? RecentSelection(Entry entry)
    {
        ExpireSelections(DateTimeOffset.UtcNow);
        if(Settings.MinimalHistory||entry.Download==null||DateTimeOffset.UtcNow-entry.When>TimeSpan.FromHours(2))return null;
        lock(recent)return recent.LastOrDefault(x=>x.When==entry.When&&
            DownloadReport.Display(Path.GetFileName(x.Candidate.File))==entry.Download.Name).Candidate;
    }
    public void ClearHistory()
    {
        Events.Clear();
        signals.ForgetSignIn(Root);
        lock(recent)recent.Clear();
    }
    internal void RecordDownload(DownloadReport download)=>Record(Kind.Download,download.Priority,download.Title,download.Summary,null,download);
    void Record(Kind kind,Level level,string title,string detail,ScanReport? report,DownloadReport? download=null)
    {
        if(disposed)return;
        var entry=new Entry(DateTimeOffset.Now,kind,level,title,detail,report,download);
        bool pending=entry.NeedsReview;
        if(Settings.MinimalHistory && kind is Kind.SignIn or Kind.Scan or Kind.Download or Kind.Decoy or Kind.Defender)
        {
            entry=entry with {Detail="Details omitted by your history setting.",Report=null,Download=null};
        }
        else if(download?.Selection is {} selected)
        {
            lock(recent)
            {
                if(recent.Count>=24)recent.Dequeue();
                recent.Enqueue((entry.When,selected));
            }
        }
        if(download?.Selection!=null&&entry.Download!=null)entry=entry with {Download=download with {Selection=null}};
        if(report?.Selection!=null&&entry.Report!=null)entry=entry with {Report=report with {Selection=null}};
        try {Events.Add(entry,pending,download?.Result);writeError=false;}
        catch(Exception ex) when(ex is IOException or ObjectDisposedException) {writeError=true;}
        Recorded?.Invoke(entry);
    }

    public string Diagnostics()
    {
        var lines=new StringBuilder();
        lines.AppendLine("PhantomGuard "+Edition);
        lines.AppendLine("Windows build "+Environment.OSVersion.Version.Build);
        lines.AppendLine("Monitoring requested: "+Settings.Active);
        lines.AppendLine("Preset: "+ Settings.Mode);
        lines.AppendLine("Markers armed: "+Markers.States.Count(s=>s.Armed));
        lines.AppendLine("Startup checks: "+LoginEvents);
        lines.AppendLine("Sign-in comparison enabled: "+Settings.CompareSignIn);
        lines.AppendLine("Defender events: "+DefenderEvents);
        lines.AppendLine("New downloads: "+DownloadEvents);
        lines.AppendLine("Automatic quarantine: "+(DownloadEvents&&Settings.CanQuarantine));
        lines.AppendLine("Catch-up enabled: "+Settings.CatchUp);
        lines.AppendLine("ZIP review enabled: "+Settings.InspectArchives);
        lines.AppendLine("Download queue: "+Downloads.Waiting);
        lines.AppendLine("Last protection test: "+(LastCheck==null?"not run":LastCheck.Passed?"passed":"needs review"));
        lines.AppendLine("Defender real-time: "+(Antivirus.RealTime?.ToString()??"unknown"));
        lines.AppendLine("Definition age days: "+(Antivirus.SignatureDays?.ToString()??"unknown"));
        lines.AppendLine("Windows audit events: "+AuditEvents);
        lines.AppendLine("History storage error: "+StorageFault);
        lines.AppendLine("Temporary activity: "+Events.Temporary);
        try
        {
            foreach(var category in Events.Get(4000).GroupBy(x=>x.Kind).OrderBy(g=>g.Key))
                lines.AppendLine(category.Key+" events: "+category.Count());
        }
        catch(IOException){lines.AppendLine("Activity counts unavailable.");}
        return lines.ToString();
    }
    public void Dispose()
    {
        lock(gate)
        {
            if(disposed)return;
            disposed=true;
            schedule.Dispose();
            boundary?.Dispose();boundary=null;
            downloads?.Dispose();
            signals.Dispose();
            Markers.Dispose();
            Events.Dispose();
        }
    }
}
