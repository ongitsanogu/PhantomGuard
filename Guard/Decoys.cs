// SPDX-License-Identifier: GPL-3.0-only
using System.Security.Cryptography;
using System.Text;
using System.ComponentModel;

namespace PhantomGuard.Guard;

public record Marker(Bait Type,Location Place,Guid Token,string FileId);
public record MarkerState(Bait Type,string FileName,bool Armed,string Note);

public sealed class Decoys : IDisposable
{
    readonly string root;
    readonly string manifest;
    readonly Action<Kind,Level,string,string> report;
    readonly object gate=new();
    readonly Dictionary<Bait,AccessSignal> signals=new();
    readonly Dictionary<Bait,MarkerState> states=new();
    readonly Dictionary<Bait,long> retry=new();
    readonly Dictionary<Bait,int> failures=new();
    readonly Dictionary<(Bait,bool),DateTime> last=new();
    readonly List<Marker> inventory;
    string? recoverInventory;
    internal bool RecoveryNeeded=>recoverInventory!=null;
    readonly Dictionary<Bait,DateTime> recent=new();
    readonly Timer maintenance;
    Preference prefs=new();
    FileSystemWatcher? watcher;
    bool closed;
    string folder="";
    string? identity;
    int epoch;
    internal event Action? Changed;

    public Decoys(string home,Action<Kind,Level,string,string> publish)
    {
        root=home;
        manifest=Path.Combine(root,"markers.json");
        try
        {
            inventory=LocalData.Read(manifest,new List<Marker>());
            if(inventory.Any(m=>m is null || !Enum.IsDefined(m.Place) || !Enum.IsDefined(m.Type) || m.Token==Guid.Empty||
                string.IsNullOrEmpty(m.FileId))||inventory.Select(m=>(m.Place,m.Type)).Distinct().Count()!=inventory.Count)
                throw new InvalidDataException("Marker inventory needs review.");
        }
        catch(Exception ex) when(ex is InvalidDataException or System.Text.Json.JsonException)
        {
            recoverInventory=LocalData.RecoveryStamp(manifest);
            inventory=new();
        }
        report=publish;
        maintenance=new Timer(_=>Recheck(),null,Timeout.Infinite,Timeout.Infinite);
    }

    public static string FileName(Bait bait)=>Templates.Get(bait).File;
    public static string Label(Bait bait)=>Templates.Get(bait).Label;
    static byte[] Contents(Marker m)=>Templates.Contents(m);
    public MarkerState[] States { get { lock(gate) return states.Values.ToArray(); } }
    public bool WatchingChanges { get { lock(gate) return watcher?.EnableRaisingEvents==true; } }
    internal bool StillWatching()
    {
        lock(gate)
        {
            if(!WatchingChanges)return false;
            try {return GuardPaths.Folder(prefs.Place,root).Equals(folder,StringComparison.OrdinalIgnoreCase)&&
                LocalFile.SameFolder(folder,identity);}
            catch(Exception ex) when(Recoverable(ex)||ex is System.Security.SecurityException){return false;}
        }
    }
    public int Owned {get { lock(gate) return inventory.Count; }}
    internal Marker[] PrivateInventory()
    {
        lock(gate)return inventory.Where(m=>m.Place==Location.Private&&prefs.Place==Location.Private&&
            prefs.Decoys.Contains(m.Type)&&states.TryGetValue(m.Type,out var s)&&s.Armed).ToArray();
    }

    internal bool Unchanged(Marker marker)
    {
        lock(gate)return !closed&&prefs.Active&&prefs.Place==Location.Private&&marker.Place==Location.Private&&
            inventory.Contains(marker)&&prefs.Decoys.Contains(marker.Type)&&
            states.TryGetValue(marker.Type,out var s)&&s.Note is "Watching" or "Rearming";
    }

    internal void UpdateAudit(Action<Marker,string> update)
    {
        lock(gate)
        {
            if(closed)return;
            bool restart=WatchingChanges;
            StopLocked();
            try
            {
                foreach(var m in inventory.Where(m=>m.Place==Location.Private))
                {
                    var path=Path.Combine(GuardPaths.Folder(Location.Private,root),FileName(m.Type));
                    if(!File.Exists(path))continue;
                    GuardPaths.ValidateFile(path);
                    using var pin=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
                    if(LocalFile.Id(pin.SafeFileHandle)==m.FileId&&pin.Length==Contents(m).Length&&
                        CryptographicOperations.FixedTimeEquals(SHA256.HashData(pin),SHA256.HashData(Contents(m))))
                        update(m,path);
                }
            }
            finally{if(restart)Start(prefs);}
        }
    }
    internal void BackupInventory()
    {
        lock(gate)
        {
            if(recoverInventory==null)return;
            LocalData.Backup(manifest,recoverInventory);
            LocalData.Save(manifest,inventory);
            recoverInventory=null;
        }
    }
    internal bool MissingOwned()
    {
        lock(gate)
        {
            if(closed||!prefs.Active||!WatchingChanges)return false;
            return inventory.Any(m=>m.Place==prefs.Place&&prefs.Decoys.Contains(m.Type)&&
                states.TryGetValue(m.Type,out var state)&&state.Note=="Missing or changed"&&
                !Path.Exists(Path.Combine(folder,FileName(m.Type))));
        }
    }
    static bool Recoverable(Exception ex)=>ex is IOException or UnauthorizedAccessException or Win32Exception
        or InvalidOperationException or ArgumentException or NotSupportedException;

    static bool Matches(string path,Marker marker)
    {
        GuardPaths.ValidateFile(path);
        using var s=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        var expected=Contents(marker);
        return LocalFile.Id(s.SafeFileHandle)==marker.FileId && s.Length==expected.Length &&
            CryptographicOperations.FixedTimeEquals(SHA256.HashData(s),SHA256.HashData(expected));
    }

    public void Start(Preference settings)
    {
        lock(gate)
        {
            ObjectDisposedException.ThrowIf(closed,this);
            if(RecoveryNeeded)throw new IOException("Finish setup to recover the marker inventory.");
            StopLocked();
            prefs=settings;
            if(!prefs.Active) return;
            folder=GuardPaths.Folder(prefs.Place,root);
            GuardPaths.EnsureFolder(folder);
            identity=LocalFile.FolderId(folder);
            foreach(var bait in prefs.Decoys.Distinct())
            {
                string name=FileName(bait), path=Path.Combine(folder,name);
                try
                {
                    if(!inventory.Any(m=>m.Type==bait&&m.Place==prefs.Place))
                    {
                        if(Path.Exists(path))
                        {
                            states[bait]=new(bait,name,false,"Existing file left alone");
                            continue;
                        }
                        var fresh=new Marker(bait,prefs.Place,Guid.NewGuid(),"");
                        string id=LocalFile.WriteNew(path,Contents(fresh));
                        inventory.Add(fresh with {FileId=id});
                        LocalData.Save(manifest,inventory);
                    }
                    Arm(bait);
                }
                catch(Exception ex) when(Recoverable(ex))
                { states[bait]=new(bait,name,false,"Check folder permissions"); }
            }
            int generation=epoch;
            watcher=new FileSystemWatcher(folder){NotifyFilter=NotifyFilters.FileName|NotifyFilters.LastWrite|NotifyFilters.Size};
            watcher.Deleted+=(_,e)=>Change(generation,e.Name);
            watcher.Renamed+=(_,e)=>{Change(generation,e.OldName);Change(generation,e.Name);};
            watcher.Changed+=(_,e)=>Change(generation,e.Name);
            watcher.Created+=(_,e)=>Change(generation,e.Name);
            watcher.Error+=(_,_)=>WatcherError(generation);
            watcher.EnableRaisingEvents=true;
        }
    }

    void WatcherError(int generation)
    {
        lock(gate)
        {
            if(generation!=epoch||closed) return;
            if(watcher!=null) watcher.EnableRaisingEvents=false;
            report(Kind.Decoy,Level.Warning,"Change monitor interrupted","Monitoring will retry automatically. Check decoy coverage in Protection.");
        }
    }
    void Arm(Bait bait)
    {
        string name=FileName(bait),path=Path.Combine(folder,name);
        var marker=inventory.FirstOrDefault(m=>m.Type==bait&&m.Place==prefs.Place);
        if(marker is null) return;
        try
        {
            if(!File.Exists(path) || !Matches(path,marker))
            {
                states[bait]=new(bait,name,false,"Missing or changed");
                return;
            }
            int generation=epoch;
            signals[bait]=new AccessSignal(path,marker.FileId,ok=>Access(generation,bait,ok));
            failures.Remove(bait);
            states[bait]=new(bait,name,true,"Watching");
        }
        catch(Exception ex) when(Recoverable(ex))
        {
            states[bait]=new(bait,name,false,"Access signal unavailable");
            // A just-created or reopened marker may still be busy. Recover
            // promptly from transient contention, then back off for persistent failures.
            int attempt=Math.Min(4,failures.GetValueOrDefault(bait)+1);
            failures[bait]=attempt;
            Retry(bait,attempt switch{1=>750,2=>2500,3=>12_000,_=>45_000});
        }
    }

    // Oplock and directory notifications drive the monitor. Do not wake the
    // process periodically when there are no outstanding markers to rearm.
    void Retry(Bait bait,int delay=1000)
    {
        retry[bait]=Environment.TickCount64+delay;
        ScheduleNext();
    }

    void ScheduleNext()
    {
        if(retry.Count==0)return;
        long due=retry.Values.Min()-Environment.TickCount64;
        maintenance.Change(Math.Max(1L,due),Timeout.Infinite);
    }

    void Recheck()
    {
        bool refreshed=false;
        lock(gate)
        {
            if(closed) return;
            long now=Environment.TickCount64;
            foreach(var key in retry.Where(p=>p.Value<=now).Select(p=>p.Key).ToArray())
            {
                retry.Remove(key);
                if(!signals.ContainsKey(key))
                {
                    Arm(key);
                    refreshed=true;
                }
            }
            ScheduleNext();
        }
        if(refreshed)Changed?.Invoke();
    }

    void Change(int generation,string? file)
    {
        lock(gate)
        {
            if(generation!=epoch||closed) return;
            foreach(var bait in prefs.Decoys)
            {
                if(!string.Equals(FileName(bait),file,StringComparison.OrdinalIgnoreCase)||
                    !inventory.Any(m=>m.Type==bait&&m.Place==prefs.Place)) continue;
                if(signals.Remove(bait,out var signal)) signal.Dispose();
                states[bait]=new(bait,FileName(bait),false,"Verifying change");
                Retry(bait);
                if(Repeat(bait,true)){Changed?.Invoke();return;}
                report(Kind.Decoy,Level.Warning,"Decoy changed",Label(bait)+" was modified, renamed or removed. Check this folder before replacing anything.");
            }
        }
    }

    bool Repeat(Bait bait,bool change)
    {
        var key=(bait,change);
        if(last.TryGetValue(key,out var seen)&&DateTime.UtcNow-seen<TimeSpan.FromSeconds(prefs.Cooldown))return true;
        last[key]=DateTime.UtcNow;
        return false;
    }

    void Access(int generation,Bait bait,bool ok)
    {
        lock(gate)
        {
            if(generation!=epoch||closed) return;
            signals.Remove(bait);
            states[bait]=new(bait,FileName(bait),false,"Rearming");
            Retry(bait);
            if(!ok){Changed?.Invoke();return;}
            var now=DateTime.UtcNow;
            bool repeated=Repeat(bait,false);
            int before=recent.Values.Count(t=>now-t<TimeSpan.FromSeconds(prefs.GroupSeconds));
            recent[bait]=now;
            int distinct=recent.Values.Count(t=>now-t<TimeSpan.FromSeconds(prefs.GroupSeconds));
            bool many=distinct>=prefs.Threshold;
            if(repeated&&(!many||before>=prefs.Threshold)){Changed?.Invoke();return;}
            var level=many || prefs.Mode==Preset.Strict ? Level.Review : Level.Info;
            report(Kind.Decoy,level,many ? "Several decoys accessed" : Label(bait)+" access",
                (many?$"{distinct} different markers in {prefs.GroupSeconds} seconds. ":"")+"Conflicting access to "+FileName(bait)+". Reader unknown. Indexing and backups can also cause this.");
        }
    }

    internal void UpdatePolicy(Preference next){lock(gate){prefs=next;recent.Clear();last.Clear();}}
    public void Stop() {lock(gate) StopLocked();}

    internal void RepairMissing(Preference settings)
    {
        lock(gate)
        {
            if(!settings.Active)throw new InvalidOperationException("Resume monitoring to repair decoys.");
            if(RecoveryNeeded)throw new IOException("Finish setup to recover the marker inventory.");
            StopLocked();
            var dir=GuardPaths.Folder(settings.Place,root);
            GuardPaths.EnsureFolder(dir);
            foreach(var m in inventory.ToArray())
            {
                if(m.Place!=settings.Place||!settings.Decoys.Contains(m.Type))continue;
                string path=Path.Combine(dir,FileName(m.Type));
                if(!Path.Exists(path))inventory.Remove(m);
            }
            LocalData.Save(manifest,inventory);
            Start(settings);
        }
    }
    void StopLocked()
    {
        epoch++;
        maintenance.Change(Timeout.Infinite,Timeout.Infinite);
        watcher?.Dispose();watcher=null;
        identity=null;
        foreach(var signal in signals.Values)signal.Dispose();
        signals.Clear();states.Clear();retry.Clear();failures.Clear();recent.Clear();last.Clear();
    }

    // Only delete intact files that still have both our original file identity and content.
    public (int Removed,int Preserved) Cleanup(Preference? keep=null)
    {
        lock(gate)
        {
            if(RecoveryNeeded)throw new IOException("Finish setup to recover the marker inventory.");
            StopLocked();
            int removed=0,preserved=0;
            foreach(var marker in inventory.ToArray())
            {
                if(keep!=null && marker.Place==keep.Place && keep.Decoys.Contains(marker.Type))continue;
                try
                {
                    string dir=GuardPaths.Folder(marker.Place,root);
                    string path=Path.Combine(dir,FileName(marker.Type));
                    if(File.Exists(path))
                    {
                        using var fs=LocalFile.OpenExclusive(path);
                        if(fs.Length!=Contents(marker).Length) {preserved++;continue;}
                        LocalFile.RemoveVerified(fs,marker.FileId,SHA256.HashData(Contents(marker)));
                        removed++;
                    }
                    inventory.Remove(marker);
                }
                catch(Exception ex) when(Recoverable(ex)){preserved++;}
            }
            LocalData.Save(manifest,inventory);
            return (removed,preserved);
        }
    }
    public void Dispose()
    {
        lock(gate)
        {
            if(closed)return;
            StopLocked();
            closed=true;
            maintenance.Dispose();
        }
    }
}
