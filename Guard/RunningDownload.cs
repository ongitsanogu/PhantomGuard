// SPDX-License-Identifier: GPL-3.0-only
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Security.Principal;

namespace PhantomGuard.Guard;

// Keep only the image and process lifetime signal, never the command line.
// This is a separate opt-in mode. A launch is not a malware verdict.
internal sealed record RunningDownload(string Image,int Pid,DateTime Utc):ProcessObservation(Image,Pid,Utc)
{
    internal static readonly Guid SecurityProvider=new("54849625-5478-4994-a5ba-3e3b0328c30d");
    internal static bool Allowed(Preference p)=>p.Active&&p.Downloads&&p.Mode is Preset.Balanced or Preset.Strict;

    internal static RunningDownload? FromFields(IList<object> fields,string account,DateTime utc)
    {
        if(fields.Count!=4||fields[0] is not string path||!ReaderBoundary.EligibleLocation(path)||
           !LaunchEvidence.DirectExe(path)||Path.GetFileName(path).Length>96)return null;
        string? target=fields[3]?.ToString();
        if((target=="S-1-0-0"?fields[2]?.ToString():target)!=account||string.IsNullOrEmpty(account))return null;
        long pid=fields[1] switch
        {
            ulong n when n<=int.MaxValue=>(long)n,
            long n=>n,uint n=>n,int n=>n,IntPtr n=>n.ToInt64(),
            string raw when raw.StartsWith("0x",StringComparison.OrdinalIgnoreCase)&&
                int.TryParse(raw.AsSpan(2),NumberStyles.AllowHexSpecifier,CultureInfo.InvariantCulture,out int n)=>n,
            _=>0
        };
        return pid is >4 and <=int.MaxValue&&pid!=Environment.ProcessId?new(path,(int)pid,utc):null;
    }

    // Bind each event to one process lifetime and one response session.
    internal bool Fresh(ReaderId id,DateTime armed,DateTime now)=>
        id.Pid==Pid&&string.Equals(id.Image,Image,StringComparison.OrdinalIgnoreCase)&&
        id.Started>=armed.Ticks&&id.Started<=Utc.Ticks&&Utc<=now&&
        now.Ticks-id.Started<=TimeSpan.FromSeconds(8).Ticks;

    internal bool Confirmed(ReaderId id,FileReview review,string pinnedId,long created,long changed,bool manual)=>
        review is {Runnable:true,Partial:false}&&review.File.Identity==pinnedId&&
        string.Equals(review.File.File,Image,StringComparison.OrdinalIgnoreCase)&&
        review.File.Size is >0 and <=Vault.Limit&&review.File.Digest is {Length:64} hash&&hash.All(char.IsAsciiHexDigit)&&
        created>0&&created<=id.Started&&changed>0&&changed<=id.Started&&
        review.File.LastWrite>0&&review.File.LastWrite<=id.Started&&
        (review.Antivirus==BufferVerdict.Malware||review.Match==true&&manual);
}

internal sealed partial class ReaderBoundary
{
    string? downloadFolder;
    string? account;

    void StartDownloads(WindowsIdentity current)
    {
        if(current.IsSystem||current.User==null||Vault.StandardDownloads()!=true)
            throw new InvalidOperationException("Use the signed-in account and standard local Downloads folder.");
        account=current.User.Value;
        downloadFolder=LocalFile.FolderId(Vault.Inbox);
        if(!Covered())throw new InvalidOperationException("Existing Process Creation success auditing and active Downloads checks are required.");
        const string query="*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4688]]";
        listener=new EventLogWatcher(new EventLogQuery("Security",PathType.LogName,query));
        listener.EventRecordWritten+=Launched;
        listener.Enabled=true;
        lock(sync)
        {
            if(failed||closed||!Covered())throw new IOException("Windows process monitoring unavailable.");
            armedAt=DateTime.UtcNow;
            accepting=true;
            status=new(true,"",false,false,"Watching new Downloads launches");
        }
        timer=new Timer(_=>Refresh(),null,2000,2000);
        session.Log(Kind.System,Level.Info,"Running download response started",status.Detail);
    }

    void Launched(object? sender,EventRecordWrittenEventArgs args)
    {
        using var entry=args.EventRecord;
        try
        {
            if(args.EventException!=null||entry is not EventLogRecord record){Fault();return;}
            if(record.Id!=4688||record.ProviderId!=RunningDownload.SecurityProvider||
               record.ProviderName!="Microsoft-Windows-Security-Auditing"||record.LogName!="Security"||
               record.RecordId is not >0||record.Version!=2||record.TimeCreated is not DateTime at||
               !string.Equals(record.MachineName?.Split('.')[0],Environment.MachineName,StringComparison.OrdinalIgnoreCase))
            {Fault();return;}
            var utc=at.ToUniversalTime();
            lock(sync)if(closed||!accepting||utc<armedAt||held!=null)return;
            using var select=new EventLogPropertySelector(new[]{
                "Event/EventData/Data[@Name='NewProcessName']","Event/EventData/Data[@Name='NewProcessId']",
                "Event/EventData/Data[@Name='SubjectUserSid']","Event/EventData/Data[@Name='TargetUserSid']"});
            var launch=RunningDownload.FromFields(record.GetPropertyValues(select),account!,utc);
            if(launch==null)return;
            if(Interlocked.Increment(ref queue)>2){Interlocked.Decrement(ref queue);Fault();return;}
            if(!ThreadPool.QueueUserWorkItem(_=>InspectLaunch(launch)))
            {Interlocked.Decrement(ref queue);Fault();}
        }
        catch(Exception){Fault();}
    }

    void InspectLaunch(RunningDownload launch)
    {
        try
        {
            var id=launch.Identify();
            if(id==null)return;
            lock(sync)
                if(closed||!accepting||held!=null||!RunningDownload.Allowed(session.Settings)||
                    !launch.Fresh(id,armedAt,DateTime.UtcNow))return;
            Respond(launch,id);
        }
        catch(Exception)
        {
            session.Log(Kind.Download,Level.Review,"Running download unverified",
                "The running image or its response could not be confirmed. Review the download.");
        }
        finally{Interlocked.Decrement(ref queue);}
    }
}
