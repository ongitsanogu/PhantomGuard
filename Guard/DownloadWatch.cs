// SPDX-License-Identifier: GPL-3.0-only
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace PhantomGuard.Guard;

public sealed record DownloadProgress(bool Watching,bool Searching,int Waiting,int Reviewed,int Held,
    DateTimeOffset? LastCheck,DateTimeOffset? LastSweep,bool Partial)
{
    public static readonly DownloadProgress Off=new(false,false,0,0,0,null,null,false);
}

// One in-flight file at a time. Live arrivals have priority over a bounded
// catch-up pass. The watcher is installed before scanning for missed files.
internal sealed class DownloadWatch:IDisposable
{
    const int MaxBytes=16*1024*1024;
    const int MaxPending=192,MaxSweep=96;
    readonly object gate=new();
    readonly object decision=new();
    readonly record struct Ticket(long Due,int Attempt,bool CatchUp,bool CanHold,long Sequence);
    readonly Dictionary<string,Ticket> pending=new(StringComparer.OrdinalIgnoreCase);
    readonly Action<Kind,Level,string,string> report;
    readonly Action<DownloadReport>? publishResult;
    readonly Action? changed;
    readonly Func<byte[],string,BufferVerdict>? provider;
    readonly Vault? vault;
    readonly Journal? receipts;
    readonly Func<bool>? canHold;
    readonly bool archives;
    readonly string folder;
    string? identity;
    FileSystemWatcher? watcher;
    readonly Timer timer;
    bool processing,closed,searching,partial;
    volatile bool enabled;
    DateTime lastWarning;
    DateTimeOffset? lastCheck,lastSweep;
    int reviewed,held;
    long seq;
    public bool Enabled=>enabled;
    internal bool StillWatching()=>enabled&&LocalFile.SameFolder(folder,identity);
    public DownloadProgress Progress
    {
        get {lock(gate)return new(enabled,searching,pending.Count,reviewed,held,lastCheck,lastSweep,partial);}
    }
    public DownloadWatch(string folder,Action<Kind,Level,string,string> publish,
        Func<byte[],string,BufferVerdict>? scan=null,Vault? vault=null,Func<bool>? canHold=null,
        Journal? receipts=null,bool archives=false,Action<DownloadReport>? publishResult=null,Action? changed=null)
    {
        this.folder=folder;
        report=publish;
        provider=scan;
        this.vault=vault;
        this.canHold=canHold;
        this.receipts=receipts;
        this.archives=archives;
        this.publishResult=publishResult;
        this.changed=changed;
        timer=new Timer(_=>ProcessOne(),null,Timeout.Infinite,Timeout.Infinite);
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("amsi.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern int AmsiInitialize(string name,out nint context);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("amsi.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern int AmsiScanBuffer(nint context,byte[] buffer,uint length,string name,nint session,out int result);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("amsi.dll",ExactSpelling=true)]
    static extern void AmsiUninitialize(nint context);
    internal static BufferVerdict Classify(int hr,int result)
    {
        if(hr!=0||result<0)return BufferVerdict.Unavailable;
        if(result>=32768)return BufferVerdict.Malware;
        if(result is >=16384 and <=20479)return BufferVerdict.Policy;
        return BufferVerdict.NoDetection;
    }
    internal static (Level,string) Verdict(BufferVerdict result)=>result switch
    {
        BufferVerdict.Malware=>(Level.Warning,"The antivirus provider detected malware. Do not open it."),
        BufferVerdict.Policy=>(Level.Warning,"Windows policy flagged this content. Leave it closed."),
        BufferVerdict.NoDetection=>(Level.Info,"The provider reported no detection in this buffer. Unknown threats can still be missed."),
        _=>(Level.Review,"Windows could not verify this download. Leave it closed.")
    };

    internal static BufferVerdict CheckBuffer(byte[] bytes,string name)
    {
        if(AmsiInitialize("PhantomGuard desktop",out nint ctx)!=0||ctx==0)return BufferVerdict.Unavailable;
        try
        {
            int hr=AmsiScanBuffer(ctx,bytes,(uint)bytes.Length,name,0,out int result);
            return Classify(hr,result);
        }
        finally {AmsiUninitialize(ctx);}
    }

    internal static bool Eligible(string name)=>Path.GetExtension(name).ToLowerInvariant() is
        ".exe" or ".msi" or ".msix" or ".ps1" or ".bat" or ".vbs" or ".cmd" or ".js" or ".scr" or
        ".dll" or ".com" or ".cpl" or ".hta" or ".jar" or ".jse" or ".vbe" or ".wsf" or ".pif" or ".lnk";
    internal static (Level,string) Scan(string file)
    {
        GuardPaths.ValidateFile(file);
        using var stream=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read|FileShare.Delete);
        _=LocalFile.Id(stream.SafeFileHandle);
        if(stream.Length==0 || stream.Length>MaxBytes)return (Level.Review,"Empty or larger than 16 MiB. Use a manual Defender scan.");
        var bytes=new byte[(int)stream.Length];
        try
        {
            stream.ReadExactly(bytes);
            return Verdict(CheckBuffer(bytes,Path.GetFileName(file)));
        }
        finally {CryptographicOperations.ZeroMemory(bytes);ScanMemory.Released(bytes.Length);}
    }

    bool Supports(string path)=>Eligible(path)||(archives&&ArchiveReview.Supported(path));
    public void Start()
    {
        lock(gate)
        {
            ObjectDisposedException.ThrowIf(closed,this);
            identity=LocalFile.FolderId(folder);
            watcher=new FileSystemWatcher(folder){NotifyFilter=NotifyFilters.FileName|NotifyFilters.LastWrite|NotifyFilters.Size};
            watcher.Created+=(_,e)=>Queue(e.FullPath,false);
            watcher.Renamed+=(_,e)=>Queue(e.FullPath,false);
            watcher.Changed+=(_,e)=>Queue(e.FullPath,true);
            watcher.Error+=(_,_)=>{
                lock(gate)
                {
                    if(closed)return;
                    enabled=false;
                    partial=true;
                    pending.Clear();
                }
                report(Kind.Download,Level.Warning,"Download checks interrupted","Some checks may have been missed. PhantomGuard will retry automatically.");
            };
            watcher.EnableRaisingEvents=true;
            enabled=true;
        }
        if(receipts!=null)Sweep();
    }

    // Only on explicit catch-up consent. No directory recursion, links, cloud
    // placeholders, arbitrary paths from the journal or scans by extension handler.
    internal bool Sweep(bool force=false)
    {
        lock(gate)
        {
            if(!enabled||closed||searching||receipts==null||force&&pending.Count>0)return false;
            searching=true;
        }
        _=Task.Run(()=>Search(force));
        return true;
    }

    void Search(bool force)
    {
        bool limited=false;
        try
        {
            var cutoff=DateTime.UtcNow.AddDays(-7);
            if(!StillWatching())throw new IOException("Downloads folder changed.");
            // A requested recheck can take multiple capped passes. Expire the
            // index once so the next automatic pass can reach the remainder.
            if(force)receipts!.ForgetChecks();
            var known=receipts!.RecentlyChecked();
            int visited=0,accepted=0;
            long bytes=0;
            foreach(var info in new DirectoryInfo(folder).EnumerateFiles())
            {
                if(!enabled)return;
                if(++visited>8192){limited=true;break;}
                if(!Supports(info.Name))continue;
                if((info.Attributes&(FileAttributes.System|FileAttributes.ReparsePoint|FileAttributes.Device|
                    FileAttributes.Offline|FileAttributes.Encrypted))!=0)continue;
                if(info.CreationTimeUtc<cutoff&&info.LastWriteTimeUtc<cutoff)continue;
                if(info.Length>Vault.Limit||info.Length==0)continue;
                if(known.Contains(DownloadStamp.Read(info).Fingerprint))continue;
                if(accepted>=MaxSweep||bytes+info.Length>512L*1024*1024){limited=true;break;}
                lock(gate)
                {
                    if(closed||!enabled)return;
                    if(pending.ContainsKey(info.FullName))continue;
                    if(pending.Count>=MaxPending){limited=true;break;}
                    pending.Add(info.FullName,new(Environment.TickCount64+150,0,true,canHold?.Invoke()==true,++seq));
                    accepted++;
                    bytes+=info.Length;
                    ScheduleNext();
                }
            }
        }
        catch(Exception){limited=true;}
        finally
        {
            lock(gate)
            {
                searching=false;
                if(!closed&&enabled)
                {
                    if(limited&&!partial)report(Kind.Download,Level.Review,"Catch-up incomplete",
                        "The folder was busy, unavailable or larger than one pass. Automatic checks will retry.");
                    partial=limited;
                    lastSweep=DateTimeOffset.Now;
                }
            }
            if(enabled)changed?.Invoke();
        }
    }

    void Queue(string file,bool onlyExisting)
    {
        if(!Supports(file))return;
        bool first;
        lock(gate)
        {
            if(closed||!enabled||onlyExisting&&receipts==null&&!pending.ContainsKey(file))return;
            if(pending.Count>=MaxPending&&!pending.ContainsKey(file))
            {
                partial=true;
                if(DateTime.UtcNow-lastWarning>TimeSpan.FromMinutes(1))
                {
                    lastWarning=DateTime.UtcNow;
                    report(Kind.Download,Level.Review,"Download queue full",receipts!=null?
                        "Recent files will be checked again automatically. Leave them closed.":"Some new files weren’t checked.");
                }
                return;
            }
            first=pending.Count==0;
            pending[file]=new(Environment.TickCount64+340,0,false,canHold?.Invoke()==true,++seq);
            ScheduleNext();
        }
        if(first)changed?.Invoke();
    }
    void ScheduleNext()
    {
        if(!closed&&enabled&&!processing&&pending.Count>0)
            timer.Change(Math.Max(1L,pending.Values.Min(p=>p.Due)-Environment.TickCount64),Timeout.Infinite);
    }

    static bool SharingViolation(Exception ex)=>ex is Win32Exception {NativeErrorCode:32 or 33}||
        ex is IOException io&&(io.HResult&0xffff) is 32 or 33;

    bool Current(string file,Ticket ticket)=>!closed&&enabled&&pending.TryGetValue(file,out var live)&&live==ticket;

    void ProcessOne()
    {
        string file;
        Ticket ticket;
        lock(gate)
        {
            if(closed||!enabled||processing||pending.Count==0)return;
            long now=Environment.TickCount64;
            (file,ticket)=pending.MinBy(p=>(p.Value.Due>now,p.Value.CatchUp,p.Value.Due,p.Value.Sequence));
            if(ticket.Due>now){ScheduleNext();return;}
            processing=true;
        }
        try {Inspect(file,ticket);}
        catch(Exception ex) when(SharingViolation(ex)&&ticket.Attempt<12)
        {
            lock(gate)
            {
                if(Current(file,ticket))pending[file]=ticket with {
                    Due=Environment.TickCount64+Math.Min(5000,350L<<ticket.Attempt),Attempt=ticket.Attempt+1};
            }
        }
        catch(Exception ex)
        {
            lock(gate)
            {
                if(Current(file,ticket))
                {
                    var block=WindowsFileEvidence.Block(ex);
                    if(receipts!=null)
                    {
                        try {receipts.Remember(DownloadStamp.Read(new FileInfo(file)),TimeSpan.FromHours(1));}
                        catch(Exception){ /* A removed or unreadable file has no reusable metadata. */ }
                    }
                    Publish(new(DownloadReport.Display(Path.GetFileName(file)),null,"Not checked",
                        block??"File busy, unavailable or unsupported.",block==null?DownloadResult.NotChecked:DownloadResult.WindowsBlock,ticket.CatchUp,0));
                }
            }
        }
        finally
        {
            bool idle,ready;
            lock(gate)
            {
                if(Current(file,ticket))pending.Remove(file);
                processing=false;
                idle=pending.Count==0;
                ready=!closed&&enabled&&pending.Values.Any(p=>p.Due<=Environment.TickCount64);
                if(!ready)ScheduleNext();
            }
            // Avoid a timer quantum between every ready item in a batch.
            if(ready)ThreadPool.QueueUserWorkItem(static (DownloadWatch next)=>next.ProcessOne(),this,preferLocal:false);
            if(idle&&enabled)changed?.Invoke();
        }
    }

    void Inspect(string file,Ticket ticket)
    {
        long start=Environment.TickCount64;
        var info=new FileInfo(file);
        string name=DownloadReport.Display(info.Name);
        if(!StillWatching())throw new IOException("Downloads folder changed.");
        try {GuardPaths.ValidateFile(file);}
        catch(FileNotFoundException){return;}
        var stamp=DownloadStamp.Read(info);
        if(stamp.Size is <=0 or >Vault.Limit)
        {
            if(stamp.Size==0&&ticket.Attempt<4)
            {
                lock(gate)if(Current(file,ticket))
                    pending[file]=ticket with {Due=Environment.TickCount64+750,Attempt=ticket.Attempt+1};
                return;
            }
            lock(gate)if(Current(file,ticket))
                Publish(new(name,stamp.Size,"Not checked",stamp.Size==0?"Empty file.":"Over the 32 MiB background limit.",
                    DownloadResult.NotChecked,ticket.CatchUp,0));
            return;
        }
        var check=FileReview.Read(file,vault,provider,archives);
        lock(decision)
        {
            lock(gate)if(!Current(file,ticket))return;
            bool matched=check.Match==true;
            bool eligible=check.Hold&&vault!=null&&ticket.CanHold&&canHold?.Invoke()==true&&
                (check.Antivirus==BufferVerdict.Malware||vault.Matches(check.File.Digest!)==true);
            string reason=matched?check.Local:check.Antivirus switch {
                BufferVerdict.Malware=>"Windows antivirus detected malware.",
                BufferVerdict.Policy=>"Windows policy flagged this content.",
                BufferVerdict.Unavailable=>DownloadReport.NoProvider+
                    (check.Concern==null?"":" "+check.Concern),
                _=>check.Concern!=null||check.Match==null?check.Local:"No antivirus detection."
            };
            if(check.ArchiveNote!=null)reason+=" "+check.ArchiveNote;
            DownloadResult result;
            if(eligible)
            {
                try {vault!.Isolate(check.File,true);result=DownloadResult.Held;}
                catch(Exception ex) when(SharingViolation(ex)&&ticket.Attempt<5){throw;}
                catch(Exception ex)
                {
                    if(WindowsFileEvidence.Block(ex) is {} block)reason+=" "+block;
                    result=DownloadResult.HoldFailed;
                }
            }
            else if(check.Hold||check.Antivirus==BufferVerdict.Policy)result=DownloadResult.Flagged;
            else if(check.Antivirus==BufferVerdict.Unavailable||check.Match==null||check.Partial)result=DownloadResult.NotChecked;
            else if(check.Concern!=null)result=DownloadResult.Review;
            else result=DownloadResult.Checked;
            var outcome=new DownloadReport(name,check.File.Size,check.Provider,reason,result,ticket.CatchUp,Environment.TickCount64-start)
            {
                Signature=check.Signature,
                LocalWarning=check.Concern!=null,
                Selection=result is DownloadResult.Checked or DownloadResult.Held?null:check.File
            };
            if(receipts!=null&&result!=DownloadResult.Held)
            {
                // Incomplete checks must not starve the next catch-up batch.
                // Live writes always replace the ticket and ignore these hints.
                TimeSpan? retry=result switch {
                    DownloadResult.HoldFailed=>TimeSpan.FromHours(1),
                    DownloadResult.NotChecked when check.Partial=>TimeSpan.FromDays(1),
                    DownloadResult.NotChecked=>TimeSpan.FromHours(2),
                    _=>null
                };
                try {receipts.Remember(stamp,retry);}
                catch(Exception){lock(gate)partial=true;}
            }
            lock(gate)
            {
                if(closed)return;
                Publish(outcome);
            }
        }
    }
    void Publish(DownloadReport outcome)
    {
        reviewed++;
        if(outcome.Result==DownloadResult.Held)held++;
        lastCheck=DateTimeOffset.Now;
        if(publishResult!=null)publishResult(outcome);
        else report(Kind.Download,outcome.Priority,outcome.Title,outcome.Summary);
    }
    public void Dispose()
    {
        lock(decision)
        {
            lock(gate)
            {
                if(closed)return;
                closed=true;enabled=false;
                pending.Clear();
                timer.Dispose();watcher?.Dispose();
            }
        }
    }
}
