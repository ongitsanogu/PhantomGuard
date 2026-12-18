// SPDX-License-Identifier: GPL-3.0-only
using System.Security.Cryptography;
using System.Text.Json;
using PhantomGuard.Guard;

namespace PhantomGuard.Desktop;

// Accept the original local LaunchLab layout only. The collector supplies
// attempt context, never the decision. Ignore exported events and exit codes.
internal static class LaunchLabRecords
{
    internal static ObservedLaunch[] Read(string file,string temp)
    {
        var folder=new FileInfo(file).Directory;
        if(folder==null||!string.Equals(folder.Parent?.FullName,Path.TrimEndingDirectorySeparator(temp),StringComparison.OrdinalIgnoreCase)||
           !folder.Name.StartsWith("Launch-",StringComparison.Ordinal)||!Guid.TryParseExact(folder.Name[7..],"N",out _)||
           Path.GetFileName(file)!="attempts.jsonl")throw new InvalidDataException();
        GuardPaths.ValidateFile(file);
        using var stream=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(stream.Length is <=0 or >524288)throw new InvalidDataException();
        using var lines=new StreamReader(stream);
        var runs=new HashSet<Guid>();
        var attempts=new List<ObservedLaunch>();
        while(lines.ReadLine() is {} line)
        {
            using var doc=JsonDocument.Parse(line,new JsonDocumentOptions{MaxDepth=5,AllowDuplicateProperties=false});
            var row=doc.RootElement;
            string Field(string key)=>row.GetProperty(key).GetString()??throw new InvalidDataException();
            var role=Field("role");
            string run=Field("run");
            if(runs.Count>=40||!Guid.TryParseExact(run,"N",out var id)||!runs.Add(id)||
               role is not ("Target" or "Control")||Field("build")!=Environment.OSVersion.Version.ToString()||
               Field("phase") is not ("Audit" or "Enforced"))throw new InvalidDataException();
            var policy=Guid.Parse(Field("expectedPolicy"));
            if(policy==Guid.Empty||!row.GetProperty("activePolicyIds").EnumerateArray().Any(v=>Guid.Parse(v.GetString()!)==policy))
                throw new InvalidDataException();
            if(!Field("begin").EndsWith('Z')||!Field("end").EndsWith('Z'))throw new InvalidDataException();
            var from=row.GetProperty("begin").GetDateTimeOffset();
            var to=row.GetProperty("end").GetDateTimeOffset();
            if(from>=to||to>DateTimeOffset.UtcNow||to-from>TimeSpan.FromSeconds(30))throw new InvalidDataException();
            var image=Path.Combine(folder.FullName,run,role+".exe");
            string hash=Field("sha256");
            if(hash.Length!=64||!hash.All(char.IsAsciiHexDigit)||hash.All(c=>c=='0'))throw new InvalidDataException();
            // A rejected start and absent markers alone never prove denial.
            // Contradictory entry evidence, however, rules out claiming it.
            bool consistent=Field("result")=="Rejected"&&!row.GetProperty("entry").GetBoolean()&&row.GetProperty("beats").GetInt32()==0;
            attempts.Add(new(image,hash,policy,from,to,consistent));
        }
        return attempts.ToArray();
    }

    internal static bool Matches(ObservedLaunch attempt)
    {
        GuardPaths.ValidateFile(attempt.ImagePath);
        using var file=new FileStream(attempt.ImagePath,FileMode.Open,FileAccess.Read,FileShare.Read);
        return file.Length is >0 and <=16777216&&
            Convert.ToHexString(SHA256.HashData(file)).Equals(attempt.Sha256,StringComparison.OrdinalIgnoreCase);
    }
}
