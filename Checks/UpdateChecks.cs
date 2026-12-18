// SPDX-License-Identifier: GPL-3.0-only
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PhantomGuard.Desktop;

internal static class UpdateChecks
{
    // Read the signed release notes from stdin. No network or process launch.
    internal static int VerifyBuild(string folder)
    {
        string notes=Console.In.ReadToEnd();
        using var key=UpdateFeed.PublicKey();
        foreach(var name in new[]{UpdateFeed.Msi,UpdateFeed.Portable})
        {
            string path=Path.Combine(Path.GetFullPath(folder),name);
            using var file=File.OpenRead(path);
            var digest="sha256:"+Convert.ToHexStringLower(SHA256.HashData(file));
            file.Position=0;
            var json=JsonSerializer.SerializeToUtf8Bytes(new[]{new{tag_name=UpdateFeed.Current,draft=false,
                prerelease=UpdateFeed.Current.Contains("-preview."),body=notes,assets=new[]{new{name,state="uploaded",size=file.Length,digest}}}});
            var release=UpdateFeed.Select(new MemoryStream(json),"v0.9.6-preview.1",name,key)??throw new InvalidDataException();
            release.Verify(file);
            if(name==UpdateFeed.Portable)
            {
                var staging=Path.Combine(AppContext.BaseDirectory,"verified-"+Guid.NewGuid().ToString("N"));
                UpdateInstall.Extract(file,staging,release.Tag);
                UpdateInstall.Dedicated(staging);
                file.Position=0;
                var files=UpdateInstall.PinPackage(file,staging);
                foreach(var item in files)item.Dispose();
                Console.WriteLine($"Verified {files.Count} staged files.");
                File.AppendAllText(Path.Combine(staging,"README.md"),"test change");
                file.Position=0;
                try
                {
                    var changed=UpdateInstall.PinPackage(file,staging);
                    foreach(var item in changed)item.Dispose();
                    throw new Exception("Expected changed package to be rejected.");
                }
                catch(InvalidDataException){Console.WriteLine("Refused modified staging files.");}
            }
            Console.WriteLine($"Verified signature and SHA-256 for {name}.");
        }
        return 0;
    }
    internal static async Task<int> Published()
    {
        // Explicit integration check only. Never install or open the downloads.
        foreach(var name in new[]{UpdateFeed.Msi,UpdateFeed.Portable})
        {
            var asset=await UpdateFeed.Check(name,CancellationToken.None,true);
            if(asset?.Tag!=UpdateFeed.Current)throw new InvalidDataException("Unexpected release.");
            Console.WriteLine($"Authenticated {asset.Name} {asset.Tag} {asset.Hash}");
        }
        return 0;
    }

    internal static int Run()
    {
        int count=0;
        void Check(bool condition,string title)
        {
            if(!condition)throw new Exception("Update check failed for "+title);
            count++;
        }
        void Refuse(Action action,string title)
        {
            try{action();}
            catch(InvalidDataException){count++;return;}
            throw new Exception("Expected rejection of "+title);
        }

        string root=Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory,Guid.NewGuid().ToString("N"))).FullName;
        var now=DateTimeOffset.UtcNow;
        Check(new UpdateState().Due(now),"first automatic check");
        Check(!new UpdateState(false).Due(now),"daily disabled");
        Check(!new UpdateState(true,now.AddHours(-23)).Due(now),"no early check");
        Check(new UpdateState(true,now.AddDays(-1)).Due(now),"next day");
        Check(new UpdateState(true,now.AddHours(1)).Due(now),"backward clock");
        foreach(string bad in new[]{"0.9.7","v00.9.7","v0.9.7-preview.0","v0.9.7-beta.1","v1.0.0/../","v1.0.0\n","v1.2.3.4"})
            Check(ReleaseVersion.Parse(bad)==null,"tag "+bad);
        Check(ReleaseVersion.Parse(UpdateFeed.Current)!=null,"build tag");
        Check(ReleaseVersion.Parse("v1.0.0")!.Value.CompareTo(ReleaseVersion.Parse("v1.0.0-preview.11")!.Value)>0,"stable supersedes preview");
        Check(ReleaseVersion.Parse("v1.0.0-preview.10")!.Value.CompareTo(ReleaseVersion.Parse("v1.0.0-preview.9")!.Value)>0,"numeric preview");
        foreach(string bad in new[]{"http://github.com/","https://github.com.example.org/","https://github.com:8443/","https://abc@github.com/"})
            Check(!UpdateFeed.Allowed(new Uri(bad)),"origin "+bad);

        using var rsa=RSA.Create(3072);
        var payload="test payload"u8.ToArray();
        string hash=Convert.ToHexStringLower(SHA256.HashData(payload));
        const string tag="v1.0.0-preview.2",name=UpdateFeed.Portable;
        var message=Encoding.ASCII.GetBytes($"PhantomGuard/v1\n{tag}\n{name}\n{payload.Length}\n{hash}");
        var signature=Convert.ToBase64String(rsa.SignData(message,HashAlgorithmName.SHA256,RSASignaturePadding.Pss));
        var item=new ReleaseAsset(tag,name,payload.Length,hash,signature);
        Check(item.Authentic(rsa),"authentic package");
        using var official=UpdateFeed.PublicKey();
        Check(official.KeySize==3072&&!item.Authentic(official),"untrusted key");
        foreach(var fake in new[]{item with {Size=1},item with {Tag="v1.2.0"},item with {Name=UpdateFeed.Msi},
            item with {Hash=new string('a',64)},item with {Signature="bad"}})Check(!fake.Authentic(rsa),"metadata binding");
        var data=new{tag_name=tag,draft=false,prerelease=true,body=$"<!-- PhantomGuard-v1 {name} {signature} -->",
            assets=new[]{new{name,state="uploaded",size=payload.Length,digest="sha256:"+hash}}};
        var json=JsonSerializer.Serialize(new object[]{new{draft=true,tag_name="v2.0.0"},data,
            new{draft=false,tag_name="v0.9.5",prerelease=false}});
        ReleaseAsset? Pick(string version,string source)=>UpdateFeed.Select(new MemoryStream(Encoding.UTF8.GetBytes(source)),version,name,rsa);
        Check(Pick("v0.9.6-preview.1",json)==item,"new signed preview");
        Check(Pick(tag,json)==null&&Pick("v1.0.1-preview.1",json)==null,"no replay or downgrade");
        Check(Pick("v0.9.6",json)==null,"stable ignores preview");
        Refuse(()=>Pick("v0.9.6-preview.1",json.Replace(hash,new string('1',64))),"changed GitHub digest");
        Refuse(()=>Pick("v0.9.6-preview.1",json.Replace("PhantomGuard-v1","invalid")),"unsigned release");
        item.Verify(new MemoryStream(payload));
        Refuse(()=>item.Verify(new MemoryStream(new byte[payload.Length])),"tampered payload");
        Refuse(()=>item.Verify(new MemoryStream(new byte[1])),"truncated payload");
        var state=new UpdateState(false,now,now,item);
        string path=Path.Combine(root,"updates.json");
        state.Save(path);
        Check(UpdateState.Read(path)==state,"cache round trip");
        using var zip=new MemoryStream();
        using(var archive=new ZipArchive(zip,ZipArchiveMode.Create,true))archive.CreateEntry("../escape");
        zip.Position=0;
        Refuse(()=>UpdateInstall.Extract(zip,Path.Combine(root,"stage"),tag),"archive traversal");
        string target=Path.Combine(root,"old"),next=Path.Combine(root,"new"),backup=Path.Combine(root,"backup");
        Directory.CreateDirectory(target);
        Directory.CreateDirectory(next);
        File.WriteAllText(Path.Combine(target,"prior"),"old");
        File.WriteAllText(Path.Combine(next,"new"),"new");
        Refuse(()=>UpdateInstall.Replace(target,next,backup,()=>throw new InvalidDataException()),"failed restart");
        Check(File.Exists(Path.Combine(target,"prior"))&&Directory.Exists(next)&&!Directory.Exists(backup),"restore previous build");
        UpdateInstall.Replace(target,next,backup,()=>{});
        Check(File.Exists(Path.Combine(target,"new"))&&File.Exists(Path.Combine(backup,"prior")),"replace with backup");
        Console.WriteLine($"{count} update checks passed.");
        return 0;
    }
}
