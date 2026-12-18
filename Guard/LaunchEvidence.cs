// SPDX-License-Identifier: GPL-3.0-only
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Xml;
using System.Xml.Linq;

namespace PhantomGuard.Guard;

public enum LaunchDecision { Unknown, WouldBlock, Blocked }

// Local Code Integrity evidence for one caller-observed attempt. A decision
// describes the selected image, never process entry, quarantine or permission.
public static class LaunchEvidence
{
    const string Provider="Microsoft-Windows-CodeIntegrity";
    const string Channel=Provider+"/Operational";
    static readonly Guid ProviderId=new("4ee76bd8-3cf4-44a0-a0ac-3937643e37a3");
    static readonly XNamespace Ns="http://schemas.microsoft.com/win/2004/08/events/event";
    const int Limit=64;

    [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]
    static extern uint QueryDosDevice(string name,[Out] char[] buffer,int length);

    static string? Volume(string image)
    {
        var buffer=new char[32768];
        if(QueryDosDevice(image[..2],buffer,buffer.Length)==0)return null;
        string device=new(buffer,0,Array.IndexOf(buffer,'\0'));
        const string prefix=@"\Device\HarddiskVolume";
        return device.StartsWith(prefix,StringComparison.OrdinalIgnoreCase)&&device.Length>prefix.Length&&
            device[prefix.Length..].All(char.IsAsciiDigit)?device:null;
    }

    internal static bool DirectExe(string path)=>
        path is {Length:>=8 and <=32767}&&char.IsAsciiLetter(path[0])&&path[1]==':'&&path[2]=='\\'&&
        path.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)&&Path.GetFileName(path).Length>4&&
        path[3..].Split('\\').All(p=>p.Length>0&&!p.EndsWith('.')&&!p.EndsWith(' ')&&
            p.IndexOfAny(Path.GetInvalidFileNameChars())<0&&!p.Any(c=>char.GetUnicodeCategory(c)==UnicodeCategory.Format))&&
        Path.GetFullPath(path)==path;

    static bool Valid(string image,string hash,Guid policy,DateTimeOffset from,DateTimeOffset to)=>
        policy!=Guid.Empty&&from<to&&to-from<=TimeSpan.FromSeconds(30)&&DirectExe(image)&&
        hash is {Length:64}&&hash.All(char.IsAsciiHexDigit)&&hash.Any(c=>c!='0');

    public static LaunchDecision Check(string imagePath,string sha256,Guid policyId,DateTimeOffset from,DateTimeOffset to)
    {
        try
        {
            if(!Valid(imagePath,sha256,policyId,from,to)||to>DateTimeOffset.UtcNow)return LaunchDecision.Unknown;
            string? volume=Volume(imagePath);
            if(volume==null)return LaunchDecision.Unknown;
            var clock=Stopwatch.StartNew();
            var decision=Classify(Read(from,to,clock),imagePath,sha256,policyId,from,to,volume);
            return clock.ElapsedMilliseconds<1500&&Volume(imagePath)==volume?decision:LaunchDecision.Unknown;
        }
        catch(Exception){return LaunchDecision.Unknown;}
    }

    static IEnumerable<string> Read(DateTimeOffset from,DateTimeOffset to,Stopwatch clock)
    {
        string filter=$"*[System[Provider[@Name='{Provider}'] and (EventID=3076 or EventID=3077) and "+
            $"TimeCreated[@SystemTime >= '{from.UtcDateTime:O}' and @SystemTime <= '{to.UtcDateTime:O}']]]";
        using var reader=new EventLogReader(new EventLogQuery(Channel,PathType.LogName,filter)){BatchSize=8};
        while(true)
        {
            long remaining=1500-clock.ElapsedMilliseconds;
            if(remaining<=0)throw new TimeoutException();
            using var record=reader.ReadEvent(TimeSpan.FromMilliseconds(remaining));
            if(record==null)break;
            if(record.LogName!=Channel||record.ProviderName!=Provider||record.ProviderId!=ProviderId||
                record.Id is not (3076 or 3077)||record.RecordId is not >0||
                !string.Equals(record.MachineName?.Split('.')[0],Environment.MachineName,StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException();
            yield return record.ToXml();
        }
        if(reader.LogStatus.Any(log=>log.StatusCode!=0))throw new InvalidDataException();
    }

    static XElement One(XElement parent,string name)=>parent.Elements(Ns+name).Single();
    static bool Same(string? a,string b)=>string.Equals(a,b,StringComparison.OrdinalIgnoreCase);
    internal static LaunchDecision Classify(IEnumerable<string> events,string image,string hash,Guid policy,
        DateTimeOffset from,DateTimeOffset to,string? volume=null)
    {
        try
        {
            if(!Valid(image,hash,policy,from,to))return LaunchDecision.Unknown;
            int count=0;
            var result=LaunchDecision.Unknown;
            foreach(string xml in events)
            {
                if(++count>Limit||xml.Length>65536)return LaunchDecision.Unknown;
                using var input=XmlReader.Create(new StringReader(xml),new XmlReaderSettings{
                    DtdProcessing=DtdProcessing.Prohibit,XmlResolver=null,MaxCharactersInDocument=65536});
                var root=XElement.Load(input);
                if(root.Name!=Ns+"Event")return LaunchDecision.Unknown;
                var system=One(root,"System");
                var provider=One(system,"Provider");
                var id=One(system,"EventID").Value;
                string? timestamp=(string?)One(system,"TimeCreated").Attribute("SystemTime");
                if((string?)provider.Attribute("Name")!=Provider||
                    !Guid.TryParse((string?)provider.Attribute("Guid"),out var guid)||guid!=ProviderId||
                    One(system,"Channel").Value!=Channel||id is not ("3076" or "3077")||
                    !long.TryParse(One(system,"EventRecordID").Value,NumberStyles.None,CultureInfo.InvariantCulture,out long record)||record<=0||
                    !DateTimeOffset.TryParseExact(timestamp,"yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'",CultureInfo.InvariantCulture,
                        DateTimeStyles.AssumeUniversal|DateTimeStyles.AdjustToUniversal,out var at))return LaunchDecision.Unknown;
                if(at<from||at>to)continue;
                var data=One(root,"EventData").Elements(Ns+"Data").ToDictionary(
                    e=>e.Attribute("Name")!.Value,e=>e.HasElements?throw new InvalidDataException():e.Value,StringComparer.OrdinalIgnoreCase);
                // Process Name can be the launcher or a DLL host. Match only
                // File Name. SHA256 Hash is a signing hash, not the flat hash.
                string file=data["File Name"];
                if(!Same(file,image)&&(volume==null||!Same(file,volume+image[2..])))continue;
                if(result!=LaunchDecision.Unknown||!Guid.TryParse(data["PolicyGUID"],out var actual)||actual!=policy||
                    data["SI Signing Scenario"]!="1"||data["SHA256 Flat Hash Size"]!="32"||
                    !Same(data["SHA256 Flat Hash"],hash))
                    return LaunchDecision.Unknown;
                result=id=="3077"?LaunchDecision.Blocked:LaunchDecision.WouldBlock;
            }
            return result;
        }
        catch(Exception){return LaunchDecision.Unknown;}
    }
}
