// SPDX-License-Identifier: GPL-3.0-only
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Text;
using System.Text.Json.Serialization;
using System.Xml.Linq;

namespace PhantomGuard.Guard;

public enum ScanOutcome { NoDetectionReported, Detection, Unverified, Incomplete, Cancelled, Review, QuarantineMatch }
public enum FileState { Unknown, Checked, Skipped, Changed, Unavailable }
public sealed record Finding(string Name,string Severity,string Action);
public sealed record ScanReport(string FileName,long? Bytes,DateTimeOffset Finished,long ElapsedMs,
    int? ExitCode,ScanOutcome Outcome,string Explanation,Finding[] Findings,
    string? Provider=null,string? LocalNote=null,string? DefenderResult=null)
{
    [JsonIgnore] public Candidate? Selection {get;init;}
    public FileState FileStatus {get;init;}
    public string? DefenderDetails {get;init;}
    public bool Partial {get;init;}
    [JsonIgnore] public string RunningApp=>DownloadReport.ProcessScope;
    public bool RiskFound {get;init;}
    [JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingDefault)] public bool Quick {get;init;}
    [JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] public string? Signature {get;init;}
    [JsonIgnore] public string Title=>Outcome switch
    {
        ScanOutcome.NoDetectionReported=>"No detection reported",
        ScanOutcome.Detection=>"Threat detected",
        ScanOutcome.Review=>"Review before opening",
        ScanOutcome.QuarantineMatch=>"Matches a quarantined file",
        ScanOutcome.Cancelled=>"Scan cancelled",
        ScanOutcome.Incomplete=>"Scan incomplete",
        _=>"Result unverified"
    };
    [JsonIgnore] public Level Priority=>Outcome switch
    {
        ScanOutcome.Detection or ScanOutcome.QuarantineMatch=>Level.Warning,
        ScanOutcome.Cancelled=>Level.Info,
        _=>Level.Review
    };
    [JsonIgnore] public string Size=>FormatSize(Bytes);
    public static string FormatSize(long? Bytes)=>Bytes switch
    {
        null=>"Unavailable",
        <1024=>$"{Bytes:N0} bytes",
        <1048576=>$"{Bytes/1024d:N1} KiB",
        <1073741824=>$"{Bytes/1048576d:N2} MiB",
        _=>$"{Bytes/1073741824d:N2} GiB"
    };
    [JsonIgnore] public string Duration=>ElapsedMs<1000?$"{ElapsedMs} ms":$"{ElapsedMs/1000d:N1} s";
    [JsonIgnore] public string Code=>ExitCode is int code?$"{code}  (0x{code:X8})":"Unavailable";
    public string AsText()
    {
        var text=new StringBuilder("PhantomGuard  |  File scan report").AppendLine()
            .AppendLine(Title).AppendLine(Explanation).AppendLine()
            .AppendLine("File  "+DownloadReport.Display(Path.GetFileName(FileName))).AppendLine("Size  "+Size)
            .AppendLine(Quick?"Scanner  Windows AMSI and local review":"Scanner  Microsoft Defender Antivirus")
            .AppendLine("Report time  "+Finished.ToString("yyyy-MM-dd HH:mm:ss zzz"))
            .AppendLine("Elapsed  "+Duration)
            .AppendLine("File recheck  "+FileStatus)
            .AppendLine("PhantomGuard quarantine  No action by this scan")
            .AppendLine(RunningApp)
            .AppendLine("This report cannot establish safety or confirm launch prevention. Keep untrusted files closed.");
        if(Partial)text.AppendLine("Coverage  Partial");
        if(!Quick)text.AppendLine("Exit code  "+Code);
        if(DefenderResult!=null)text.AppendLine("Defender scan  "+DefenderResult);
        if(DefenderDetails!=null&&DefenderDetails!=Explanation)text.AppendLine("Defender details  "+DefenderDetails);
        if(Provider!=null)text.AppendLine("Windows AMSI  "+Provider);
        if(Signature!=null)text.AppendLine("Embedded signature  "+Signature+" (offline check only, no assurance of safety)");
        if(LocalNote!=null)text.AppendLine("Local review  "+LocalNote);
        foreach(var hit in Findings)
            text.AppendLine().AppendLine("Threat  "+hit.Name).AppendLine("Severity  "+hit.Severity).AppendLine("Action  "+hit.Action);
        return text.ToString();
    }
    public void SaveText(string path)
    {
        using var output=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None);
        using var writer=new StreamWriter(output);
        writer.Write(AsText());
    }
}

internal sealed record ScanEvent(int Id,string Detection,string Threat,string Severity,string Action);
internal sealed record ScanEvents(bool Complete,List<ScanEvent> Matches);

public static partial class Defender
{
    static string Display(string? value,int limit)=>new string((value??"").Where(c=>!char.IsControl(c)&&
        char.GetUnicodeCategory(c)!=UnicodeCategory.Format).Take(limit).ToArray()).Trim();

    // Defender prefixes resources with types such as file:_ and containerfile:_.
    // Compare the entire path, never a basename or a prefix shared with another file.
    static bool ResourceMatches(string resource,string path)
    {
        foreach(string part in resource.Split([";file:_",";containerfile:_","\r","\n"],StringSplitOptions.RemoveEmptyEntries))
        {
            string value=part.Trim();
            foreach(string prefix in new[]{"file:_","containerfile:_","file:","containerfile:"})
                if(value.StartsWith(prefix,StringComparison.OrdinalIgnoreCase)){value=value[prefix.Length..];break;}
            if(value.Equals(path,StringComparison.OrdinalIgnoreCase)||
                value.StartsWith(path+"->",StringComparison.OrdinalIgnoreCase))return true;
        }
        return false;
    }

    internal static ScanEvent? MatchEvent(int id,string xml,string path)
    {
        if(id is not (1116 or 1117 or 1118 or 1119))return null;
        var fields=XElement.Parse(xml).Descendants().Where(n=>n.Name.LocalName=="Data")
            .ToLookup(n=>(string?)n.Attribute("Name")??"",n=>n.Value,StringComparer.OrdinalIgnoreCase);
        if(!fields["Path"].Any())throw new InvalidDataException("Missing Defender event path.");
        if(!fields["Path"].Any(v=>ResourceMatches(v,path)))return null;
        string Field(string key,int max=100)=>Display(fields[key].FirstOrDefault(),max);
        string name=Field("Threat Name",160),severity=Field("Severity Name",48),action=Field("Action Name");
        string error=Field("Error Code",32);
        if(id==1116)action="";
        else if(id is 1118 or 1119)action="Action failed"+(action.Length>0?" • "+action:"")+(error.Length>0?" ("+error+")":"");
        else if(error.Length>0&&error is not ("0" or "0x00000000" or "0x0"))action="Action unconfirmed ("+error+")";
        return new(id,Field("Detection ID"),name,severity,action);
    }

    static ScanEvents ReadEvents(string path,DateTimeOffset start,DateTimeOffset end)
    {
        var matches=new List<ScanEvent>();
        const string log=@"Microsoft-Windows-Windows Defender/Operational";
        try
        {
            using var config=new EventLogConfiguration(log);
            if(!config.IsEnabled)return new(false,matches);
            string stamp=start.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ",CultureInfo.InvariantCulture);
            var query=new EventLogQuery(log,PathType.LogName,
                $"*[System[(EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119) and TimeCreated[@SystemTime >= '{stamp}']]]")
                {ReverseDirection=true};
            using var reader=new EventLogReader(query);
            for(int i=0;i<256;i++)
            {
                using var record=reader.ReadEvent();
                if(record==null)return new(true,matches);
                if(record.TimeCreated is not DateTime at)return new(false,matches);
                if(at.ToUniversalTime()<start.UtcDateTime||at.ToUniversalTime()>end.UtcDateTime)continue;
                var match=MatchEvent(record.Id,record.ToXml(),path);
                if(match!=null)matches.Add(match);
            }
        }
        catch(Exception ex) when(ex is EventLogException or UnauthorizedAccessException or System.Security.SecurityException
            or InvalidOperationException or ArgumentException or Win32Exception or InvalidDataException or System.Xml.XmlException){ }
        return new(false,matches);
    }

    // An exit code of zero can also mean Defender already took action. Do not
    // derive a clean verdict from that number, a missing file or an empty log alone.
    internal static ScanReport Describe(string name,long? bytes,long ms,int? code,ScanEvents events,bool unchanged)
    {
        ScanReport Result(ScanOutcome outcome,string message,Finding[]? hits=null)=>
            new(name,bytes,DateTimeOffset.Now,ms,code,outcome,message,hits??[])
            {Partial=!events.Complete||code!=0||!unchanged,DefenderResult=outcome switch {
                ScanOutcome.Detection=>"Matching detection",
                ScanOutcome.NoDetectionReported=>"No detection reported",
                _=>"Inconclusive"
            }+(!events.Complete?" • detection records incomplete":"")};
        if(events.Matches.Count>0)
        {
            var groups=events.Matches.GroupBy(e=>e.Detection.Length>0?"id:"+e.Detection:"name:"+e.Threat).ToArray();
            var findings=groups.Take(5).Select(g=>new Finding(
                g.Select(e=>e.Threat).FirstOrDefault(s=>s.Length>0)??"Name unavailable",
                g.Select(e=>e.Severity).FirstOrDefault(s=>s.Length>0)??"Unknown",
                g.Select(e=>e.Action).FirstOrDefault(s=>s.Length>0)??"No action confirmed")).ToArray();
            string note="Defender flagged this file path during the scan. Keep the file closed.";
            if(code!=0)note+=" The scan may need further attention.";
            if(!unchanged)note+=" The original file changed or is no longer available.";
            if(groups.Length>5)note+=" Showing the five most recent findings.";
            if(!events.Complete)note+=" Some event details were unavailable.";
            return Result(ScanOutcome.Detection,note,findings);
        }
        if(code==null)return Result(ScanOutcome.Incomplete,"Defender did not finish within three minutes. It may still be scanning. Keep the file closed.");
        if(code==2)return Result(ScanOutcome.Unverified,"Defender reported a scan error or a threat needing attention. No matching detection could be confirmed. Keep the file closed.");
        if(code!=0)return Result(ScanOutcome.Incomplete,"Defender could not complete the scan. Keep the file closed and retry.");
        if(!unchanged)return Result(ScanOutcome.Unverified,"The file changed or became unavailable during the scan. Keep it closed and select it again.");
        if(!events.Complete)return Result(ScanOutcome.Unverified,"Defender finished, but its detection records were unavailable or incomplete. Keep the file closed.");
        return Result(ScanOutcome.NoDetectionReported,"Defender reported no matching threat. A RAT or other malware can still go undetected. Keep the file closed if you don’t trust it.");
    }

    static (long Size,long Created,long Modified) Snapshot(string path)
    {
        GuardPaths.ValidateFile(path);
        var file=new FileInfo(path);
        return (file.Length,file.CreationTimeUtc.Ticks,file.LastWriteTimeUtc.Ticks);
    }

    internal static ScanReport Combine(ScanReport primary,FileReview? review,bool unchanged)=>
        Combine(primary,review,unchanged&&review!=null?FileState.Checked:
            review!=null?FileState.Changed:primary.Bytes is <=0 or >Vault.Limit?FileState.Skipped:FileState.Unavailable);

    static ScanReport Combine(ScanReport primary,FileReview? review,FileState state)
    {
        bool unchanged=state==FileState.Checked;
        var result=primary with {
            FileStatus=state,
            Partial=primary.Partial||!unchanged||review==null||review.Partial||review.Match==null||review.Antivirus==BufferVerdict.Unavailable,
            DefenderResult=primary.Quick?"Not requested":primary.DefenderResult??primary.Title,
            DefenderDetails=primary.Quick?null:primary.Explanation,
            Provider=review?.Provider??"Not checked",
            Signature=review?.Signature,
            LocalNote=review?.Evidence??(state==FileState.Skipped?"Skipped. Requires a nonempty file up to 32 MiB.":"Local evidence unavailable."),
            RiskFound=review?.Concern!=null||review?.Antivirus==BufferVerdict.Policy,
            Selection=unchanged&&review!=null&&GuardPaths.IsUnder(review.File.File,Vault.Inbox)?review.File:null
        };
        if(review!=null&&!unchanged)
            return result with {Outcome=primary.Outcome==ScanOutcome.Detection||review.Antivirus==BufferVerdict.Malware?
                ScanOutcome.Detection:ScanOutcome.Unverified,
                Explanation=(state==FileState.Changed?"The file changed.":"The file could not be rechecked.")+
                    " The evidence cannot verify the current file. Keep it closed and select it again."};
        if(primary.Outcome==ScanOutcome.Detection)return result;
        if(review?.Antivirus==BufferVerdict.Malware)
            return result with {Outcome=ScanOutcome.Detection,Explanation="Windows antivirus detected malware in the selected bytes. Keep the file closed. Removal has not been confirmed."};
        if(review?.Match==true)
            return result with {Outcome=ScanOutcome.QuarantineMatch,Explanation="You previously isolated a copy. Keep this file closed. This scan did not quarantine it or stop a running app."};
        if(review?.Antivirus==BufferVerdict.Policy)
            return result with {Outcome=ScanOutcome.Review,Explanation="AMSI reported a policy restriction. Launch prevention is unconfirmed. Leave it closed."};
        if(primary.Outcome!=ScanOutcome.NoDetectionReported)return result;
        if(result.Partial||review==null)
            return result with {Outcome=ScanOutcome.Unverified,Explanation="One or more checks couldn’t verify the selected file. Keep it closed."};
        if(review.Concern!=null||review.Runnable)
            return result with {Outcome=ScanOutcome.Review,Explanation=review.Concern!=null?
                "PhantomGuard found warning signs despite no antivirus detection. Leave this file closed.":
                "Antivirus reported no detection. Keep this program closed unless you can verify its source."};
        return result;
    }

    public static Task<ScanReport> Scan(string path,Vault? vault=null)=>RunScan(path,vault,true);

    // Same local evidence as the watcher. No process launch, elevation or
    // automatic quarantine. A full, user-requested Defender scan is separate.
    internal static Task<ScanReport> ReviewOnly(string path,Vault? vault,Func<byte[],string,BufferVerdict>? provider,
        Candidate? expected=null)=>Task.Run(()=>{
        long start=Environment.TickCount64;
        string name=DownloadReport.Display(Path.GetFileName(path));
        long? bytes=null;
        ScanReport Result(ScanOutcome outcome,string message)=>new(name,bytes,DateTimeOffset.Now,Environment.TickCount64-start,null,
            outcome,message,[],"Not checked","Local review unavailable.","Not requested"){Quick=true,
                FileStatus=bytes is <=0 or >Vault.Limit?FileState.Skipped:FileState.Unavailable,
                Partial=outcome!=ScanOutcome.NoDetectionReported};
        try
        {
            path=Path.GetFullPath(path);
            if(expected!=null&&!string.Equals(expected.File,path,StringComparison.OrdinalIgnoreCase))
                return Result(ScanOutcome.Incomplete,"This selection changed. Keep it closed and choose the file again.") with {FileStatus=FileState.Changed};
            bytes=Snapshot(path).Size;
            if(bytes is <=0 or >Vault.Limit)
                return Result(ScanOutcome.Incomplete,"Quick checks require a nonempty file up to 32 MiB. Keep it closed and choose Start scan to request a Defender scan.") with {LocalNote="Skipped due to file size."};
            var review=FileReview.Read(path,vault,provider);
            var state=expected!=null&&expected!=review.File?FileState.Changed:review.Recheck();
            bool same=state==FileState.Checked;
            var primary=same?Result(ScanOutcome.NoDetectionReported,"No detection during this quick check. A full Defender scan was not requested. Unknown threats can still be missed. Keep untrusted files closed."):
                Result(ScanOutcome.Unverified,"The file changed or is no longer available. Leave it closed and select it again.");
            return Combine(primary,review,state);
        }
        catch(Exception ex) when(WindowsFileEvidence.Block(ex) is {} block)
        {
            return Result(ScanOutcome.Detection,block) with {RiskFound=true,LocalNote="Windows blocked file access."};
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or Win32Exception or
            InvalidOperationException or ArgumentException or System.Security.SecurityException or NotSupportedException)
        {
            return Result(ScanOutcome.Incomplete,"Couldn’t read this file. Keep it closed. Choose an available local file outside synced or linked folders.");
        }
    });

    internal static Task<ScanReport> RunScan(string path,Vault? vault,bool elevate)=>Task.Run(async ()=>{
        string name=Display(Path.GetFileName(path),260);
        var clock=Stopwatch.StartNew();
        long? bytes=null;
        FileReview? review=null;
        ScanReport Failure(string description,ScanOutcome result=ScanOutcome.Incomplete)=>
            Combine(new(name,bytes,DateTimeOffset.Now,clock.ElapsedMilliseconds,null,result,description+" Keep the file closed.",[])
                {Partial=true,DefenderResult=result==ScanOutcome.Cancelled?"Cancelled":"Unavailable"},review,
                review?.Recheck()??(bytes is <=0 or >Vault.Limit?FileState.Skipped:FileState.Unavailable));
        ScanReport Blocked(string detail,ScanReport? completed=null)=>(
            completed??new ScanReport(name,bytes,DateTimeOffset.Now,clock.ElapsedMilliseconds,null,ScanOutcome.Detection,detail,[],
                "Not checked","Windows blocked access to the selected file.","Not run")) with
                {Outcome=ScanOutcome.Detection,Explanation=detail,Selection=null,RiskFound=true,Partial=true,FileStatus=FileState.Unavailable};
        try
        {
            path=Path.GetFullPath(path);
            var before=Snapshot(path);
            bytes=before.Size;
            var since=DateTimeOffset.UtcNow;
            if(bytes is >0 and <=Vault.Limit)
            {
                try {review=FileReview.Read(path,vault);}
                catch(Exception ex) when(WindowsFileEvidence.Block(ex) is {} detail){return Blocked(detail);}
                catch(Exception){ /* Defender can still check a file we cannot read. */ }
            }
            string cli=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"Windows Defender","MpCmdRun.exe");
            if(!File.Exists(cli))return Failure("Microsoft Defender’s custom scanner is unavailable on this PC.");
            var start=new ProcessStartInfo(cli) {
                UseShellExecute=elevate,Verb=elevate?"runas":"",WorkingDirectory=Path.GetDirectoryName(cli)!,
                ArgumentList={"-Scan","-ScanType","3","-File",path}
            };
            using var process=Process.Start(start);
            if(process==null)return Failure("Windows did not start the scan. Try again.");
            int? code=null;
            try
            {
                await process.WaitForExitAsync().WaitAsync(TimeSpan.FromMinutes(3)).ConfigureAwait(false);
                code=process.ExitCode;
            }
            catch(TimeoutException){ }
            // Give the event service time to commit the scanner's final action.
            await Task.Delay(750).ConfigureAwait(false);
            var events=ReadEvents(path,since,DateTimeOffset.UtcNow);
            if(events.Matches.All(e=>e.Id==1116))
            {
                await Task.Delay(1000).ConfigureAwait(false);
                var late=ReadEvents(path,since,DateTimeOffset.UtcNow);
                events=Merge(events,late);
            }
            FileState state=FileState.Unavailable;
            bool metadataUnchanged=false;
            try
            {
                metadataUnchanged=Snapshot(path)==before;
                state=!metadataUnchanged?FileState.Changed:review?.Recheck()??
                    (bytes is <=0 or >Vault.Limit?FileState.Skipped:FileState.Unavailable);
            }
            catch(Exception ex) when(WindowsFileEvidence.Block(ex) is {} detail)
            {
                return Blocked(detail,Combine(Describe(name,bytes,clock.ElapsedMilliseconds,code,events,false),review,false));
            }
            catch(Exception ex) when(ex is IOException or UnauthorizedAccessException){ }
            var primary=Describe(name,bytes,clock.ElapsedMilliseconds,code,events,
                metadataUnchanged&&(review==null||state==FileState.Checked));
            return Combine(primary,review,state);
        }
        catch(Win32Exception ex) when(ex.NativeErrorCode==1223)
        {return Failure("The Defender prompt was cancelled. The custom scan did not run. Any local results appear below.",ScanOutcome.Cancelled);}
        catch(Win32Exception ex){return Failure($"Windows could not run the Defender scan (error {ex.NativeErrorCode}).");}
        catch(IOException ex) when(WindowsFileEvidence.Block(ex) is {} detail){return Blocked(detail);}
        catch(UnauthorizedAccessException){return Failure("Access denied. Choose a readable local file and try again.");}
        catch(IOException){return Failure("Choose an available, regular local file outside synced or linked folders.");}
        catch(Exception ex) when(ex is InvalidOperationException or ArgumentException or System.Security.SecurityException or NotSupportedException)
        {return Failure("Windows could not verify the scan. Leave the file closed and retry.");}
    });

    internal static ScanEvents Merge(ScanEvents first,ScanEvents late)=>
        new(first.Complete&&late.Complete,late.Matches.Union(first.Matches).ToList());
}
