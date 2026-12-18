// SPDX-License-Identifier: GPL-3.0-only
using Microsoft.Win32;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;

namespace PhantomGuard.Guard;

public record Health(bool? RealTime,string Note,DateTimeOffset Checked,int? SignatureDays=null,bool Outdated=false)
{
    public string Definitions=>Outdated?"Update recommended":SignatureDays switch {
        0=>"Updated today",1=>"Updated yesterday",int n=>$"{n} days old",_=>"Unknown"};
}
public static partial class Defender
{
    internal static Health DescribeHealth(bool? enabled,bool? realTime,long? age,bool outdated)
    {
        bool? running=enabled==false||realTime==false?false:realTime;
        int? days=age is >=0 and <65535?(int)age:null;
        string note=enabled==false?"Defender Antivirus off":running switch {
            true=>"Real-time protection on",false=>"Real-time protection off",_=>"Real-time status unavailable"};
        return new(running,note,DateTimeOffset.Now,days,outdated||days>=7);
    }

    // Query only antivirus status. No sample uploads, exclusions or policy changes.
    public static Health Status()
    {
        try
        {
            var locatorType=Type.GetTypeFromProgID("WbemScripting.SWbemLocator");
            if(locatorType!=null)
            {
                dynamic locator=Activator.CreateInstance(locatorType)!;
                dynamic service=locator.ConnectServer(".",@"root\Microsoft\Windows\Defender");
                dynamic rows=service.ExecQuery("SELECT RealTimeProtectionEnabled, AntivirusEnabled, AntivirusSignatureAge FROM MSFT_MpComputerStatus");
                foreach(dynamic row in rows)
                {
                    object? running=row.RealTimeProtectionEnabled,enabled=row.AntivirusEnabled,age=row.AntivirusSignatureAge;
                    return DescribeHealth(enabled as bool?,running as bool?,age==null?null:Convert.ToInt64(age),false);
                }
            }
        }
        catch(Exception) { /* Report unavailable rather than infer status from a process name. */ }
        return new(null,"Status unavailable",DateTimeOffset.Now);
    }

}

internal sealed class WindowsSignals(Action<Kind,Level,string,string> report) : IDisposable
{
    const string DefenderLog=@"Microsoft-Windows-Windows Defender/Operational";
    readonly object gate=new();
    readonly Dictionary<string,DateTime> last=new();
    readonly List<EventLogWatcher> listeners=new();
    readonly ReaderReview review=new();
    readonly Dictionary<string,Bait> files=new(StringComparer.OrdinalIgnoreCase);
    Preference prefs=new();
    int busy;
    Dictionary<string,string>? login;
    SignInIndex? startupIndex;
    bool indexIssue;
    int epoch;
    public bool DefenderListening {get;private set;}
    public bool AuditListening {get;private set;}
    public bool LoginListening {get;private set;}

    public void UpdatePolicy(Preference settings)
    {
        lock(gate){prefs=settings;review.Reset();}
    }
    public void Start(Preference settings,string root,Decoys markers)
    {
        lock(gate)
        {
            Dispose();
            if(!settings.Active)return;
            prefs=settings;
            if(settings.DefenderWatch)
                DefenderListening=Watch(DefenderLog,"*[System[(EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119 or "+
                    "EventID=1121 or EventID=1123 or EventID=1126 or EventID=1127 or EventID=3002 or EventID=3007 or "+
                    "EventID=5000 or EventID=5001 or EventID=5008 or EventID=5013)]]",Kind.Defender);
            if(settings.StartupWatch)
            {
                startupIndex=settings.CompareSignIn?new SignInIndex(root):null;
                CheckLogin(settings.Mode);
            }
            // Optional Windows Security evidence, narrowed at the provider to the exact marker paths.
            // No audit policy changes, privilege requests or collection of unrelated file events.
            if(settings.Audit && settings.Decoys.Length>0)
            {
                string folder=GuardPaths.Folder(settings.Place,root);
                foreach(var marker in markers.States.Where(m=>m.Armed))
                    files[Path.Combine(folder,Decoys.FileName(marker.Type))]=marker.Type;
                if(!folder.Contains('\'') && files.Count>0)
                    AuditListening=Watch("Security",ReaderReview.Query(files.Keys),Kind.Decoy);
            }
        }
    }

    bool Watch(string channel,string filter,Kind kind)
    {
        EventLogWatcher? listener=null;
        int generation=epoch;
        try
        {
            listener=new EventLogWatcher(new EventLogQuery(channel,PathType.LogName,filter));
            listener.EventRecordWritten+=(_,e)=>
            {
                using var record=e.EventRecord;
                try
                {
                    // Enqueue a small value snapshot, never the event record or its full XML.
                    if(e.EventException!=null || record==null)
                    {
                        ThreadPool.QueueUserWorkItem(_=>Fault(generation,kind));
                        return;
                    }
                    if(kind==Kind.Decoy)
                    {
                        var read=ReadEvent.Parse(record.ToXml(),record.TimeCreated?.ToUniversalTime()??DateTime.MinValue);
                        if(read!=null)QueueReview(generation,read);
                    }
                    else if(Result(record.Id,record.Id is >=1116 and <=1119?record.ToXml():null) is {} message)
                        ThreadPool.QueueUserWorkItem(_=>Publish(generation,kind,message));
                }
                catch(Exception) {ThreadPool.QueueUserWorkItem(_=>Fault(generation,kind));}
            };
            listener.Enabled=true;
            listeners.Add(listener);
            return true;
        }
        catch(Exception ex) when(ex is EventLogException or UnauthorizedAccessException or System.Security.SecurityException
            or ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {listener?.Dispose();return false;}
    }

    internal static (Level,string,string)? Reader(string xml)=>ReadEvent.Parse(xml,DateTime.MinValue)?.Summary;

    int queued;
    void QueueReview(int generation,ReadEvent read)
    {
        // Bound work during a burst. Do not wait on the Windows event thread.
        if(Interlocked.Increment(ref queued)>64)
        {
            Interlocked.Decrement(ref queued);
            if(Interlocked.Exchange(ref missed,1)==0)
                ThreadPool.QueueUserWorkItem(_=>Publish(generation,Kind.Decoy,(Level.Review,
                    "Reader review busy","Some file audit events could not be reviewed.")));
            return;
        }
        ThreadPool.QueueUserWorkItem(_=>{
            try {Review(generation,read);}
            catch(Exception){Publish(generation,Kind.Decoy,(Level.Review,"Reader unavailable","The associated app could not be verified."));}
            finally {if(Interlocked.Decrement(ref queued)==0)Volatile.Write(ref missed,0);}
        });
    }
    int missed;

    void Review(int generation,ReadEvent read)
    {
        Bait marker;
        lock(gate)
        {
            if(generation!=epoch||!files.TryGetValue(read.File,out marker))return;
            Publish(generation,Kind.Decoy,read.Summary);
        }
        var id=read.Identify();
        if(id==null)return;
        int count;
        lock(gate)
        {
            if(generation!=epoch)return;
            count=review.Add(id,marker,read.Utc,prefs);
            if(count==0)return;
        }
        bool? connected=null;
        try{connected=Connections.HasNonLoopback(id.Pid);}
        catch(Exception){ }
        if(read.Identify()!=id)connected=null;
        string network=connected switch{
            true=>"A non-loopback TCP connection was open. This can include LAN traffic.",
            false=>"No non-loopback TCP connection was visible in the snapshot.",
            _=>"The app or its connection state could not be rechecked."
        };
        Publish(generation,Kind.Decoy,(connected==true?Level.Warning:Level.Review,"One app read several decoy groups",
            $"{read.Display} read {count} markers across multiple groups. {network} This does not prove a transfer. Check Protection for restrictions."));
        lock(gate)
        {
            if(generation!=epoch||connected!=true||!prefs.CheckReaders||prefs.Mode==Preset.Observe||
                !read.Image.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)||!GuardPaths.IsUnder(read.Image,Vault.Inbox)||
                Interlocked.CompareExchange(ref busy,1,0)!=0)return;
        }
        try
        {
            GuardPaths.ValidateFile(read.Image);
            using var pin=new FileStream(read.Image,FileMode.Open,FileAccess.Read,FileShare.Read);
            _=LocalFile.Id(pin.SafeFileHandle);
            if(read.Identify()!=id||pin.Length>16*1024*1024||pin.Length==0)
                throw new IOException("Image unavailable.");
            var (level,note)=DownloadWatch.Scan(read.Image);
            Publish(generation,Kind.Scan,(level,"Automatic reader check",read.Display+" on disk • "+note));
        }
        catch(Exception)
        {
            Publish(generation,Kind.Scan,(Level.Review,"Reader check unavailable","The file changed, exceeded the size limit or was unavailable. Review it in Windows Security."));
        }
        finally{Volatile.Write(ref busy,0);}
    }
    internal static (Level,string,string)? Result(int id,string? xml=null)
    {
        string subject="A threat",action="Unconfirmed";
        if(xml!=null)
        {
            try
            {
                var fields=XElement.Parse(xml).Descendants().Where(n=>n.Name.LocalName=="Data")
                    .ToLookup(n=>(string?)n.Attribute("Name")??"",n=>n.Value,StringComparer.OrdinalIgnoreCase);
                // This channel is machine-wide. Never store a user's resource
                // path, account, command line or the full Windows event.
                string? Label(string key,int max)
                {
                    var value=fields[key].FirstOrDefault();
                    return string.IsNullOrWhiteSpace(value)||value.IndexOfAny(['\\','/'])>=0&&key!="Threat Name"||
                        value.Contains('\\')||value.Contains("://")?null:DownloadReport.Display(value,max);
                }
                subject=Label("Threat Name",120)??subject;
                action=Label("Action Name",70)??action;
                if(id==1117&&fields["Error Code"].FirstOrDefault() is {Length:>0} code&&code is not ("0" or "0x0" or "0x00000000"))
                    id=1118;
            }
            catch(System.Xml.XmlException){ }
        }
        return id switch {
            1116=>(Level.Warning,"Defender detected a threat",subject+" was reported. Keep the affected file closed and check the response in Protection history."),
            1117=>(Level.Review,"Defender reported an action",subject+" • "+action+". Check the result in Windows Security before taking further action."),
            1118 or 1119=>(Level.Warning,"Defender action failed",subject+" • "+action+". Removal was not confirmed. Open Windows Security and review the threat."),
            1121=>(Level.Warning,"Defender blocked an action","A Windows attack surface reduction rule stopped an action. Review Protection history to see which app was involved."),
            1123=>(Level.Review,"Windows protected a folder","Controlled folder access blocked a change. Check Windows Security before allowing any app to modify protected files."),
            1126=>(Level.Warning,"Defender blocked a connection","Windows network protection reported a block. This event describes a single action. Check Protection history for the app involved."),
            1127=>(Level.Warning,"Windows blocked a disk write","Controlled folder access blocked a disk sector write. Review this event in Windows Security."),
            3002 or 5008=>(Level.Warning,"Defender protection interrupted","Windows reported a failure. Review antivirus protection and scan your PC."),
            3007=>(Level.Review,"Defender recovered","A protection component restarted. Consider a full scan for the time it was unavailable."),
            5000=>(Level.Info,"Defender real-time protection enabled","Windows reported that real-time protection was enabled."),
            5001=>(Level.Warning,"Defender real-time protection turned off","Review your current antivirus provider in Windows Security."),
            5013=>(Level.Warning,"Defender blocked a settings change","Tamper protection reported a blocked change. If you did not expect this, review Windows Security and run a scan."),
            _=>null
        };
    }

    void Fault(int generation,Kind kind)
    {
        lock(gate)
        {
            if(generation!=epoch)return;
            if(kind==Kind.Defender) DefenderListening=false; else AuditListening=false;
            Publish(generation,kind,(Level.Review,"Windows event source unavailable","Review access or restart monitoring. No policy was changed."));
        }
    }
    void Publish(int generation,Kind kind,(Level level,string title,string detail) value)
    {
        lock(gate)
        {
            if(generation!=epoch)return;
            var key=value.title+value.detail;
            if(last.TryGetValue(key,out var time) && DateTime.UtcNow-time<TimeSpan.FromSeconds(15))return;
            if(last.Count>=100)last.Clear();
            last[key]=DateTime.UtcNow;
            report(kind,value.level,value.title,value.detail);
        }
    }

    static Dictionary<string,string>? LoginSnapshot(Dictionary<string,string> targets)
    {
        try
        {
            var entries=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
            foreach(string part in new[]{"Run","RunOnce"})
            {
                using var k=Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\"+part);
                if(k==null) continue;
                foreach(var name in k.GetValueNames())
                {
                    if(k.GetValue(name,null,RegistryValueOptions.DoNotExpandEnvironmentNames) is string command)
                    {
                        string key=part+"/"+name;
                        entries[key]=Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(command)));
                        if(targets.Count<2048&&SignInConnection.Target(command) is {} path)targets[key]=path;
                    }
                }
            }
            string startup=Environment.GetFolderPath(Environment.SpecialFolder.Startup);
            if(!string.IsNullOrEmpty(startup) && Directory.Exists(startup) && !startup.StartsWith('\\'))
                foreach(var item in new DirectoryInfo(startup).EnumerateFiles())
                {
                    if(item.Name==Login.LinkName && Login.Registered) continue;
                    entries["Startup/"+item.Name]=item.LastWriteTimeUtc.Ticks.ToString();
                }
            return entries;
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or System.Security.SecurityException
            or ArgumentException or InvalidOperationException) { return null; }
    }

    public void ForgetSignIn(string root)
    {
        lock(gate)
        {
            SignInIndex.Clear(root);
            if(startupIndex!=null)startupIndex=new SignInIndex(root);
            indexIssue=false;
        }
    }

    public void CheckLogin(Preset mode)
    {
        lock(gate)
        {
            var targets=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
            var now=LoginSnapshot(targets);
            if(now==null) {LoginListening=false;return;}
            LoginListening=true;
            bool afterRestart=login==null;
            int count=0;
            string? first=null;
            if(startupIndex!=null)
            {
                var check=startupIndex.Check(now,DateTimeOffset.UtcNow);
                if(check.Unavailable&&!indexIssue)
                    report(Kind.SignIn,Level.Review,"Sign-in comparison unavailable","Live checks can continue. Check free space and profile access.");
                indexIssue=check.Unavailable;
                if(afterRestart)
                {
                    count=check.Count;
                    first=check.First;
                }
            }
            if(login!=null)
                foreach(var pair in now)
                    if(!login.TryGetValue(pair.Key,out var old)||old!=pair.Value){count++;first??=pair.Key;}
            if(count>0&&first!=null)
            {
                string text=DownloadReport.Display(first,70)+(count==1?"":$" and {count-1} more");
                // Only a single live change. A persisted comparison has no
                // timing evidence tying its change to this TCP snapshot.
                if(!afterRestart&&count==1&&targets.TryGetValue(first,out var path)&&SignInConnection.Observed(path))
                {
                    report(Kind.SignIn,Level.Review,"Sign-in app had an open connection",
                        $"{DownloadReport.Display(Path.GetFileName(path),70)} matches the changed sign-in target. "+
                        "A non-loopback TCP connection was open. This may be local traffic. The source of the change is unknown.");
                    login=now;
                    return;
                }
                report(Kind.SignIn,mode==Preset.Strict ? Level.Warning : Level.Review,
                    afterRestart?"Sign-in changes since last check":"Sign-in apps changed",
                    $"{text}. Check whether you expected this. PhantomGuard left the entries alone.");
            }
            login=now;
        }
    }
    public void Dispose()
    {
        lock(gate)
        {
            epoch++;
            foreach(var sub in listeners)sub.Dispose();
            listeners.Clear();last.Clear();login=null;files.Clear();review.Reset();
            startupIndex=null;indexIssue=false;
            DefenderListening=AuditListening=LoginListening=false;
        }
    }
}
