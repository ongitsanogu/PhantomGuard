// SPDX-License-Identifier: GPL-3.0-only
using System.Diagnostics;
using System.Globalization;
using System.Xml.Linq;

namespace PhantomGuard.Guard;

internal sealed record ReaderId(int Pid,long Started,string Image);
internal sealed record ReadEvent(string File,string Image,int Pid,DateTime Utc):ProcessObservation(Image,Pid,Utc)
{
    internal static ReadEvent? Parse(string xml,DateTime at,bool includeProof=false)
    {
        var data=XElement.Parse(xml).Descendants().Where(x=>x.Name.LocalName=="Data")
            .ToDictionary(x=>(string?)x.Attribute("Name")??"",x=>x.Value);
        if(!data.TryGetValue("ObjectName",out var path)|| !data.TryGetValue("ProcessName",out var app)||
           !data.TryGetValue("AccessMask",out var mask)||string.IsNullOrWhiteSpace(app))return null;
        if(!mask.StartsWith("0x",StringComparison.OrdinalIgnoreCase)||
           !uint.TryParse(mask.AsSpan(2),NumberStyles.HexNumber,null,out var rights)||(rights&1)==0)return null;
        if(!includeProof&&string.Equals(app,Environment.ProcessPath,StringComparison.OrdinalIgnoreCase))return null;
        string name=Path.GetFileName(app);
        if(name.Length>96||name.Length==0||name=="-")return null;
        int pid=0;
        if(data.TryGetValue("ProcessId",out var raw)&&raw.StartsWith("0x",StringComparison.OrdinalIgnoreCase))
            int.TryParse(raw.AsSpan(2),NumberStyles.HexNumber,null,out pid);
        return new(path,app,pid,at);
    }

    internal (Level,string,string) Summary=>(Level.Review,"Windows recorded a decoy read",
        Display+" read "+Path.GetFileName(File)+". A read by itself does not establish a threat.");
}

internal abstract record ProcessObservation(string Image,int Pid,DateTime Utc)
{
    internal string Display=>new(Path.GetFileName(Image).Where(c=>!char.IsControl(c)&&
        char.GetUnicodeCategory(c)!=UnicodeCategory.Format).ToArray());

    internal ReaderId? Identify()
    {
        if(Pid<=4||Pid==Environment.ProcessId||!Path.IsPathFullyQualified(Image)||Image.StartsWith('\\'))return null;
        var age=DateTime.UtcNow-Utc;
        if(age<TimeSpan.Zero||age>TimeSpan.FromSeconds(75))return null;
        try
        {
            using var self=Process.GetCurrentProcess();
            using var app=Process.GetProcessById(Pid);
            if(app.SessionId!=self.SessionId||app.HasExited)return null;
            var start=app.StartTime.ToUniversalTime();
            if(start>Utc||!string.Equals(app.MainModule?.FileName,Image,StringComparison.OrdinalIgnoreCase)||app.HasExited)return null;
            // Open a launched file using its original spelling, including
            // inside a case-sensitive directory. Decoy grouping stays folded.
            return new(Pid,start.Ticks,this is RunningDownload?Image:Image.ToUpperInvariant());
        }
        catch(Exception){return null;}
    }
}

// Each short window belongs to a single observed process lifetime. No endpoints
// or full image paths are written to history. This is a review signal only.
internal sealed class ReaderReview
{
    sealed class Group
    {
        public Dictionary<Bait,DateTime> Seen {get;}=new();
        public DateTime LastCheck;
    }
    readonly Dictionary<ReaderId,Group> groups=new();
    public void Reset()=>groups.Clear();
    internal int Add(ReaderId id,Bait marker,DateTime now,Preference options)
    {
        if(!groups.TryGetValue(id,out var group))
        {
            if(groups.Count>=64)groups.Remove(groups.MinBy(x=>x.Value.Seen.Values.Max()).Key);
            groups[id]=group=new Group();
        }
        // Windows callbacks can finish out of order. Anchor the window to the
        // newest observed timestamp, without discarding other in-window reads.
        var newest=group.Seen.Count==0?now:group.Seen.Values.Max();
        if(now>newest)newest=now;
        var cutoff=newest.AddSeconds(-options.GroupSeconds);
        if(now<cutoff||group.Seen.TryGetValue(marker,out var prior)&&now<=prior)return 0;
        group.Seen[marker]=now;
        if(group.LastCheck>cutoff)return 0;
        var recent=group.Seen.Where(p=>p.Value>=cutoff).Select(p=>p.Key).ToArray();
        if(recent.Length<options.Threshold||recent.Select(b=>Templates.Get(b).Family).Distinct().Count()<2)return 0;
        group.LastCheck=newest;
        return recent.Length;
    }

    internal static string Query(IEnumerable<string> paths)
    {
        // Keep each selector small even with the whole template library selected.
        var selectors=paths.Chunk(5).Select(names=>new XElement("Select",new XAttribute("Path","Security"),
            "*[System[(EventID=4663)] and EventData["+
            string.Join(" or ",names.Select(n=>"Data[@Name='ObjectName']='"+n+"'"))+"]]"));
        return new XElement("QueryList",new XElement("Query",new XAttribute("Id",0),
            new XAttribute("Path","Security"),selectors)).ToString(SaveOptions.DisableFormatting);
    }
}
