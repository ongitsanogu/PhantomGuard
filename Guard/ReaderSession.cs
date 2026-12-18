// SPDX-License-Identifier: GPL-3.0-only
using System.Diagnostics.Eventing.Reader;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.InteropServices;

namespace PhantomGuard.Guard;

public record ReaderStatus(bool Armed,string App,bool Paused,bool Filtered,string Detail)
{
    public bool Held=>App.Length!=0;
    internal long PauseTimestamp {get;init;}
    internal long AuditCallbackTimestamp {get;init;}
    internal static ReaderStatus Off=>new(false,"",false,false,"Off for this session");
}

public sealed partial class GuardSession
{
    ReaderBoundary? boundary;
    public ReaderStatus Response=>Volatile.Read(ref boundary)?.Status??ReaderStatus.Off;
    public bool DownloadResponse=>Volatile.Read(ref boundary)?.DownloadsOnly==true;
    public void StartResponse()=>StartResponseSession(false);
    public void StartDownloadResponse()=>StartResponseSession(true);
    void StartResponseSession(bool downloadsOnly)
    {
        lock(gate)
        {
            if(fixture||disposed||boundary!=null)throw new InvalidOperationException("A new response session cannot start.");
            if(downloadsOnly?(!RunningDownload.Allowed(current)||!DownloadEvents):!ReaderBoundary.Allowed(current))
                throw new InvalidOperationException(downloadsOnly?"Use active Balanced or Strict download monitoring.":
                    "Use active Balanced or Strict monitoring with private decoys.");
            var next=new ReaderBoundary(this,downloadsOnly);
            try{next.Start();boundary=next;}
            catch{next.Dispose();throw;}
        }
        Changed?.Invoke();
    }
    public void StopResponse()
    {
        lock(gate)
        {
            boundary?.Stop();boundary=null;
        }
        Changed?.Invoke();
    }
    public void ReleaseReader()=>ReleaseReader(Response);
    public void ReleaseReader(ReaderStatus expected)
    {
        lock(gate)
        {
            if(boundary==null)throw new InvalidOperationException("Reader response has stopped.");
            boundary.Release(expected);
        }
        Changed?.Invoke();
    }
    internal void ResumeLabReader()
    {
        lock(gate)boundary?.ResumeLabReader();
    }
    internal void NotifyResponse()=>Changed?.Invoke();
    internal ReaderBoundary StartFixtureResponse()=>StartFixtureResponse(false);
    internal ReaderBoundary StartFixtureResponse(bool downloadsOnly)
    {
        lock(gate)
        {
            if(!fixture||disposed||boundary!=null)throw new InvalidOperationException();
            return boundary=new ReaderBoundary(this,downloadsOnly);
        }
    }
    internal bool IsFixture=>fixture;
}

internal interface IReaderHold : IDisposable
{
    bool Alive {get;}
    bool Unique();
    void Resume();
}
internal interface IReaderNetwork : IDisposable { bool Installed(); }

internal sealed partial class ReaderBoundary(GuardSession session,bool downloadsOnly=false) : IDisposable
{
    internal bool DownloadsOnly=>downloadsOnly;
    internal bool Compatible(Preference prior,Preference next)=>downloadsOnly?RunningDownload.Allowed(next):
        Allowed(next)&&prior.GroupSeconds==next.GroupSeconds&&prior.Threshold==next.Threshold&&prior.Decoys.SequenceEqual(next.Decoys);
    readonly object sync=new();
    readonly Dictionary<string,Marker> files=new(StringComparer.OrdinalIgnoreCase);
    readonly HashSet<Marker> added=new();
    readonly HashSet<string> confirmed=new(StringComparer.OrdinalIgnoreCase);
    readonly ReaderReview review=new();
    readonly FileSystemAuditRule rule=new(WindowsIdentity.GetCurrent().User!,FileSystemRights.ReadData,AuditFlags.Success);
    EventLogWatcher? listener;
    Timer? timer;
    IReaderHold? held;
    IReaderNetwork? network;
    volatile ReaderStatus status=ReaderStatus.Off;
    public ReaderStatus Status=>status;
    bool closed,accepting,failed;
    int queue;
    DateTime armedAt;
    internal static bool Allowed(Preference p)=>p.Active&&p.Mode!=Preset.Observe&&p.Place==Location.Private&&
        p.Decoys.Length>=p.Threshold&&p.Decoys.Select(m=>Templates.Get(m).Family).Distinct().Count()>=2;

    void Audit(Marker m,string path,bool enable)
    {
        if(enable?!files.ContainsKey(path):!added.Contains(m))return;
        var file=new FileInfo(path);
        var acl=file.GetAccessControl(AccessControlSections.Audit);
        if(enable)
        {
            foreach(FileSystemAuditRule entry in acl.GetAuditRules(true,true,typeof(SecurityIdentifier)))
                if(entry.IdentityReference.Equals(rule.IdentityReference)&&(entry.AuditFlags&AuditFlags.Success)!=0)
                {
                    if((entry.FileSystemRights&FileSystemRights.ReadData)==0)
                        throw new IOException("An existing file audit rule prevents setup.");
                    return;
                }
            acl.AddAuditRule(rule);
            added.Add(m);
        }
        else acl.RemoveAuditRuleSpecific(rule);
        file.SetAccessControl(acl);
    }

    public void Start()
    {
        if(!OperatingSystem.IsWindowsVersionAtLeast(10,0,22000)||RuntimeInformation.ProcessArchitecture!=Architecture.X64)
            throw new InvalidOperationException("This preview requires Windows 11 x64.");
        using var current=WindowsIdentity.GetCurrent();
        if(!new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator))
            throw new InvalidOperationException("Quit PhantomGuard from the tray and use Run as administrator for this session.");
        if(downloadsOnly){StartDownloads(current);return;}
        var folder=GuardPaths.Folder(Location.Private,session.Root);
        if(folder.Contains('\''))throw new IOException("This profile cannot be filtered by the Windows audit log.");
        foreach(var m in session.Markers.PrivateInventory())files.Add(Path.Combine(folder,Decoys.FileName(m.Type)),m);
        if(files.Count!=session.Settings.Decoys.Length)throw new IOException("Wait until all selected private decoys are armed.");
        session.Markers.UpdateAudit((m,p)=>Audit(m,p,true));
        listener=new EventLogWatcher(new EventLogQuery("Security",PathType.LogName,ReaderReview.Query(files.Keys)));
        listener.EventRecordWritten+=Recorded;
        listener.Enabled=true;
        // A live read of every marker must appear in this subscription. Merely
        // opening the event log is not enough to claim working attribution.
        session.Markers.UpdateAudit((m,p)=>{});
        lock(sync)
        {
            var end=Environment.TickCount64+5500;
            while(!failed&&confirmed.Count!=files.Count&&Environment.TickCount64<end)Monitor.Wait(sync,100);
            if(confirmed.Count!=files.Count||closed||failed||!AuditEnabled())
                throw new IOException($"Windows confirmed {confirmed.Count} of {files.Count} reads. File System success auditing is required. Response is off.");
            accepting=true;
            armedAt=DateTime.UtcNow;
            status=new(true,"",false,false,$"Windows confirmed {files.Count} private decoys");
        }
        timer=new Timer(_=>Refresh(),null,2000,2000);
        session.Log(Kind.System,Level.Info,"Reader response armed",status.Detail);
    }

    void Recorded(object? sender,EventRecordWrittenEventArgs args)
    {
        long received=System.Diagnostics.Stopwatch.GetTimestamp();
        using var record=args.EventRecord;
        try
        {
            if(record==null||args.EventException!=null){Fault();return;}
            if(record.Id!=4663||record.ProviderName!="Microsoft-Windows-Security-Auditing"||record.TimeCreated==null)return;
            var read=ReadEvent.Parse(record.ToXml(),record.TimeCreated.Value.ToUniversalTime(),true);
            if(read==null||!files.TryGetValue(read.File,out var marker))return;
            lock(sync)
            {
                if(closed)return;
                if(read.Pid==Environment.ProcessId)
                {
                    if(!accepting&&string.Equals(read.Image,Environment.ProcessPath,StringComparison.OrdinalIgnoreCase))
                    {confirmed.Add(read.File);Monitor.PulseAll(sync);}
                    return;
                }
                if(!accepting||read.Utc<armedAt||held!=null||!EligibleLocation(read.Image))return;
            }
            if(Interlocked.Increment(ref queue)>48){Interlocked.Decrement(ref queue);Fault();return;}
            ThreadPool.QueueUserWorkItem(_=>{
                try{Inspect(read,marker,received);}
                catch(Exception){session.Log(Kind.Decoy,Level.Warning,"Reader response unverified","Review this reader. The identity or action could not be verified.");}
                finally{Interlocked.Decrement(ref queue);}
            });
        }
        catch(Exception){Fault();}
    }

    void Fault()
    {
        lock(sync)
        {
            if(closed||failed)return;
            failed=true;
            Monitor.PulseAll(sync);
            accepting=false;
            status=status with {Armed=false,Detail="Audit interrupted. Stop and rearm this session."};
        }
        session.NotifyResponse();
    }
    void Inspect(ReadEvent read,Marker marker,long received)
    {
        var id=read.Identify();
        if(id==null||!session.Markers.Unchanged(marker))return;
        lock(sync)
        {
            var prefs=session.Settings;
            if(closed||!accepting||read.Utc<armedAt||held!=null||!Allowed(prefs)||review.Add(id,marker.Type,read.Utc,prefs)==0)return;
        }
        Respond(read,id,received);
    }

    void Respond(ProcessObservation read,ReaderId id,long received=0)
    {
        if(downloadsOnly!=(read is RunningDownload))return;
        var target=ConfirmedReader.Verify(read,id,session.Vault);
        if(target==null)
        {
            if(!downloadsOnly)session.Log(Kind.Decoy,Level.Review,"Reader left running",read.Display+" accessed multiple groups. No verified malware or manual hold match.");
            return;
        }
        try
        {
            if(!Covered()){Fault();return;}
            ReaderStatus result;
            lock(sync)
            {
                if(closed||held!=null||!accepting||read.Utc<armedAt||read.Identify()!=id||
                   !target.Alive||DateTime.UtcNow-read.Utc>TimeSpan.FromSeconds(8))return;
                if(downloadsOnly)
                {
                    if(read is not RunningDownload launch||!RunningDownload.Allowed(session.Settings)||
                       !target.ReadyForDownload(launch,session.Vault,armedAt))return;
                }
                else if(!Allowed(session.Settings))return;
                var reason=(downloadsOnly?"Running download • ":"")+target.Reason;
                long pauseTimestamp=0;
                try
                {
                    target.Pause();
                    pauseTimestamp=System.Diagnostics.Stopwatch.GetTimestamp();
                }
                catch(Exception){reason+=". Windows pause unavailable";}
                try
                {
                    if(target.Unique())network=NetworkLease.Create(target);
                    else reason+=". Shared executable, network policy skipped";
                }
                catch(Exception ex){reason+=". "+ex.Message;}
                bool paused;
                try{paused=target.Paused;}
                catch{network?.Dispose();network=null;throw;}
                if(!paused&&network==null)reason+=". Neither restriction confirmed";
                else {held=target;target=null;}
                result=new(true,read.Display,paused,network!=null,reason)
                    {PauseTimestamp=paused?pauseTimestamp:0,AuditCallbackTimestamp=received};
                if(held!=null)status=result;
            }
            session.Log(downloadsOnly?Kind.Download:Kind.Decoy,Level.Warning,downloadsOnly?"Running download • review now":"Reader response • review now",result.App+" • "+result.Detail+
                (result.Paused?" • Paused":" • Pause unconfirmed")+
                (result.Filtered?" • App filters installed":" • No verified network block")+". Review in Protection.");
            session.NotifyResponse();
        }
        finally{target?.Dispose();}
    }

    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.U1)]
    static extern bool AuditQuerySystemPolicy(in Guid category,uint count,out nint policy);
    [DllImport("advapi32.dll")]
    static extern void AuditFree(nint policy);
    bool AuditEnabled()
    {
        Guid category=downloadsOnly?new("0CCE922B-69AE-11D9-BED3-505054503030"):new("0CCE921D-69AE-11D9-BED3-505054503030");
        if(!AuditQuerySystemPolicy(in category,1,out var policy)||policy==0)return false;
        // AUDIT_POLICY_INFORMATION starts with the subcategory GUID and flags.
        try{return Marshal.PtrToStructure<Guid>(policy)==category&&(Marshal.ReadInt32(policy,16)&1)!=0;}
        finally{AuditFree(policy);}
    }

    internal void FixtureHold(IReaderHold reader,IReaderNetwork? filters)
    {
        lock(sync)
        {
            if(!session.IsFixture||closed||failed||held!=null)throw new InvalidOperationException();
            accepting=true;
            held=reader;network=filters;
            status=new(true,"Fixture.exe",true,filters!=null,"Synthetic review");
        }
    }

    bool Covered()=>AuditEnabled()&&(downloadsOnly?
        session.DownloadEvents&&Vault.StandardDownloads()==true&&LocalFile.SameFolder(Vault.Inbox,downloadFolder):
        files.Values.All(session.Markers.Unchanged));

    void Refresh()
    {
        bool covered;
        try{covered=Covered();}
        catch(Exception){covered=false;}
        CheckCoverage(covered);
    }

    internal void CheckCoverage(bool covered)
    {
        bool changed=false;
        lock(sync)
        {
            if(closed)return;
            if(!covered&&accepting)
            {
                failed=true;accepting=false;changed=true;
                status=status with {Armed=false,Detail=downloadsOnly?"Process audit or Downloads coverage lost. Stop and rearm.":"Audit or marker coverage lost. Stop and rearm."};
            }
            if(held!=null)
            {
                bool? alive;
                try{alive=held.Alive;}
                catch(Exception){alive=null;}
                if(alive==false){Clear();changed=true;}
                else
                {
                    if(alive==null&&!failed)
                    {
                        failed=true;accepting=false;changed=true;
                        status=status with {Armed=false,Detail="Cannot verify reader lifetime. Review now."};
                    }
                    if(network!=null)
                    {
                        bool valid;
                        try{valid=alive==true&&held.Unique()&&network.Installed();}
                        catch(Exception){valid=false;}
                        if(!valid)
                        {
                            network.Dispose();network=null;changed=true;
                            if(!status.Paused)Clear();
                            else status=status with {Filtered=false,Detail=accepting?
                                "Shared app name or unverified filters. Review now.":
                                "Monitoring interrupted and filters removed. Review and rearm."};
                        }
                    }
                }
            }
        }
        if(changed)session.NotifyResponse();
    }
    void Clear()
    {
        network?.Dispose();network=null;
        held?.Dispose();held=null;
        status=new(accepting,"",false,false,accepting?(downloadsOnly?"Watching new Downloads launches":"Waiting for verified readers"):"Stop and rearm this session.");
        review.Reset();
        armedAt=DateTime.UtcNow;
    }
    public void Release(ReaderStatus expected)
    {
        lock(sync)
        {
            // A second incident can have identical display fields. Only the
            // exact immutable snapshot displayed at review time is valid.
            if(closed||held==null||!ReferenceEquals(expected,status))
                throw new InvalidOperationException("Reader status changed. Review the current restriction again.");
            Clear();
        }
        session.Log(downloadsOnly?Kind.Download:Kind.Decoy,Level.Info,downloadsOnly?"Download restrictions released":"Reader restrictions released","Released this session’s temporary controls.");
    }
    internal void ResumeLabReader()
    {
        lock(sync)
        {
            if(Environment.UserName!="WDAGUtilityAccount"||status.App!="PGReader.exe"||
                network?.Installed()!=true||held==null)throw new InvalidOperationException();
            held.Resume();
            status=status with {Paused=false};
        }
    }
    internal void Stop()=>Close(false);
    public void Dispose()=>Close(true);
    void Close(bool shutdown)
    {
        lock(sync)
        {
            if(closed)return;
            if(!shutdown&&held!=null)throw new InvalidOperationException("Review the current restriction first.");
            closed=true;accepting=false;Clear();
            status=ReaderStatus.Off;
        }
        timer?.Dispose();
        listener?.Dispose();
        if(added.Count>0)
        {
            try{session.Markers.UpdateAudit((m,p)=>Audit(m,p,false));}
            catch(Exception){session.Log(Kind.System,Level.Review,"Marker audit cleanup incomplete","Windows may retain read auditing for some synthetic markers.");}
        }
    }
}
