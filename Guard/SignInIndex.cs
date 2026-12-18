// SPDX-License-Identifier: GPL-3.0-only
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace PhantomGuard.Guard;

// Optional comparison of the last successfully observed sign-in entries. Only
// salted hashes are stored. No command, executable path or registry name is saved.
internal sealed class SignInIndex(string root)
{
    internal sealed record Snapshot(Guid Salt,DateTimeOffset Checked,string[] Entries);
    internal sealed record Difference(int Count,string? First,bool Unavailable);
    string PathName=>Path.Combine(root,"signin-index.json");
    Snapshot? cached;
    bool loaded;

    internal static void Clear(string root)
    {
        string path=Path.Combine(root,"signin-index.json");
        if(!File.Exists(path))return;
        GuardPaths.ValidateFile(path);
        LocalData.Save(path,new Snapshot(Guid.Empty,DateTimeOffset.MinValue,[]));
    }

    internal Difference Check(Dictionary<string,string> entries,DateTimeOffset when)
    {
        try
        {
            if(!loaded)
            {
                cached=LocalData.Read<Snapshot?>(PathName,null);
                loaded=true;
            }
            if(entries.Count>2048)return new(0,null,true);
            var prior=cached;
            if(prior?.Entries==null||prior.Salt==Guid.Empty||prior.Entries.Length>2048||
                prior.Entries.Any(e=>e==null||e.Length!=64||!e.All(Uri.IsHexDigit))||
                when-prior.Checked>TimeSpan.FromDays(7)||when<prior.Checked.AddMinutes(-5))prior=null;
            var salt=prior?.Salt??Guid.NewGuid();
            var known=prior?.Entries.ToHashSet(StringComparer.Ordinal);
            var next=new string[entries.Count];
            int i=0,count=0;
            string? first=null;
            foreach(var pair in entries)
            {
                string key=pair.Key.ToUpperInvariant();
                string id=Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{salt:N}\0{key}\0{pair.Value}")));
                next[i++]=id;
                if(known!=null&&!known.Contains(id)){count++;first??=pair.Key;}
            }
            if(prior==null||count>0||prior.Entries.Length!=next.Length||when-prior.Checked>TimeSpan.FromHours(24))
            {
                var current=new Snapshot(salt,when,next);
                LocalData.Save(PathName,current);
                cached=current;
            }
            return new(count,first,false);
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException
            or System.Security.SecurityException or NotSupportedException)
        {return new(0,null,true);}
    }
}
