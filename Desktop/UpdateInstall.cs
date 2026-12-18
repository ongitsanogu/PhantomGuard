// SPDX-License-Identifier: GPL-3.0-only
using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Windows;
using PhantomGuard.Guard;

namespace PhantomGuard.Desktop;

internal static class UpdateInstall
{
    const string Exe="PhantomGuard.exe";
    static string Root=>Path.Combine(GuardPaths.Profile,"Updates");
    static string Installed=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Programs","PhantomGuard");
    internal static bool IsMsi=>Same(AppContext.BaseDirectory,Installed);
    static bool Same(string a,string b)=>Path.TrimEndingDirectorySeparator(a).Equals(
        Path.TrimEndingDirectorySeparator(b),StringComparison.OrdinalIgnoreCase);
    static void StandardAccount()
    {
        using var account=WindowsIdentity.GetCurrent();
        if(new WindowsPrincipal(account).IsInRole(WindowsBuiltInRole.Administrator))
            throw new IOException("Restart PhantomGuard without administrator rights before updating.");
    }

    // Only replace a dedicated portable distribution. Refuse extra user files,
    // profile ancestors, linked paths and MSI-managed directories.
    internal static void Dedicated(string folder)
    {
        GuardPaths.ValidateFolder(folder);
        if(Same(folder,Installed)||Same(folder,GuardPaths.Profile)||GuardPaths.IsUnder(GuardPaths.Profile,folder)||
            GuardPaths.IsUnder(folder,GuardPaths.Profile)||Same(folder,GuardPaths.UserRoot)||
            Directory.GetParent(folder)==null)throw new IOException("Choose a dedicated portable folder.");
        foreach(var name in new[]{Exe,"PhantomGuard.dll","Guard.dll","PhantomGuard.runtimeconfig.json","Source.zip"})
            GuardPaths.ValidateFile(Path.Combine(folder,name));
        foreach(var path in Directory.EnumerateFileSystemEntries(folder))
        {
            string name=Path.GetFileName(path);
            if(name=="docs"&&Directory.Exists(path))
            {
                GuardPaths.ValidateFolder(path);
                foreach(var child in Directory.EnumerateFileSystemEntries(path))
                {
                    GuardPaths.ValidateFile(child);
                    if(Path.GetFileName(child)!="phantomguard.png")throw ExtraFiles();
                }
                continue;
            }
            GuardPaths.ValidateFile(path);
            if(!name.EndsWith(".dll",StringComparison.OrdinalIgnoreCase)&&
                name is not (Exe or "createdump.exe" or "DOTNET-LICENSE.txt" or "LICENSE" or "PhantomGuard.deps.json" or
                "PhantomGuard.runtimeconfig.json" or "README.md" or "Source.zip" or "TESTING.md" or
                "THIRD-PARTY-NOTICES.txt" or "WINDOWSDESKTOP-LICENSE.txt"))throw ExtraFiles();
        }
        static IOException ExtraFiles()=>new("Extra files found. Use View releases to update in a new folder.");
    }

    internal static void Extract(Stream file,string folder,string tag)
    {
        if(Path.Exists(folder))throw new IOException("Update staging folder is occupied.");
        GuardPaths.EnsureFolder(folder);
        using var zip=new ZipArchive(file,ZipArchiveMode.Read,true);
        long left=512L*1024*1024;
        if(zip.Entries.Count is <1 or >1024)throw new InvalidDataException("Unexpected package contents.");
        foreach(var item in zip.Entries)
        {
            var parts=item.FullName.Split('/');
            if((parts.Length!=1&&item.FullName!="docs/phantomguard.png")||
                parts.Any(p=>p.Length==0||p.StartsWith('.')||p.EndsWith('.')||p.EndsWith(' ')||
                    p.IndexOfAny(Path.GetInvalidFileNameChars())>=0)||item.Length>left)
                throw new InvalidDataException("Unexpected archive entry.");
            left-=item.Length;
            var path=Path.Combine(folder,item.FullName);
            GuardPaths.EnsureFolder(Path.GetDirectoryName(path)!);
            using var input=item.Open();
            using var output=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None);
            input.CopyTo(output);
            if(output.Length!=item.Length)throw new InvalidDataException("Truncated update.");
        }
        if("v"+FileVersionInfo.GetVersionInfo(Path.Combine(folder,Exe)).ProductVersion?.Split('+')[0]!=tag)
            throw new InvalidDataException("Unexpected application version.");
        GuardPaths.ValidateFile(Path.Combine(folder,"PhantomGuard.dll"));
        GuardPaths.ValidateFile(Path.Combine(folder,"Guard.dll"));
    }

    internal static async Task<string> Prepare(ReleaseAsset release,CancellationToken ct)
    {
        StandardAccount();
        if(release.Name!=(IsMsi?UpdateFeed.Msi:UpdateFeed.Portable))throw new InvalidDataException();
        if(!IsMsi)Dedicated(Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory));
        GuardPaths.EnsureFolder(Root);
        string folder=Path.Combine(Root,Guid.NewGuid().ToString("N"));
        GuardPaths.EnsureFolder(folder);
        await UpdateFeed.Download(release,folder,ct).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        Stage(folder,release);
        return folder;
    }

    internal static void Stage(string folder,ReleaseAsset release)
    {
        using var key=UpdateFeed.PublicKey();
        if(!release.Authentic(key))throw new InvalidDataException("Invalid release metadata.");
        File.WriteAllText(Path.Combine(folder,"release.json"),JsonSerializer.Serialize(release));
        if(!IsMsi)
        {
            using var file=File.OpenRead(Path.Combine(folder,release.Name));
            release.Verify(file);
            Extract(file,Path.Combine(folder,"app"),release.Tag);
        }
    }

    // Recheck the staged executable and its runtime against the signed archive
    // and keep them read-locked until the worker has staged the replacement.
    internal static List<FileStream> PinPackage(Stream file,string folder)
    {
        var locks=new List<FileStream>();
        try
        {
            GuardPaths.ValidateFolder(folder);
            using var zip=new ZipArchive(file,ZipArchiveMode.Read,true);
            foreach(var item in zip.Entries)
            {
                string path=Path.Combine(folder,item.FullName);
                if(!GuardPaths.IsUnder(path,folder))throw new InvalidDataException();
                GuardPaths.ValidateFile(path);
                var local=File.OpenRead(path);
                locks.Add(local);
                using var source=item.Open();
                if(local.Length!=item.Length||!SHA256.HashData(local).SequenceEqual(SHA256.HashData(source)))
                    throw new InvalidDataException("Staged files changed.");
            }
            if(Directory.EnumerateFiles(folder,"*",new EnumerationOptions{
                AttributesToSkip=FileAttributes.ReparsePoint,IgnoreInaccessible=false,RecurseSubdirectories=true
            }).Count()!=zip.Entries.Count)throw new InvalidDataException("Unexpected update files.");
            return locks;
        }
        catch{foreach(var hold in locks)hold.Dispose();throw;}
    }

    // Never recursively remove a directory. Retire only verified package
    // contents in a completed, dated update workspace under the local profile.
    internal static void RetireDownloads()
    {
        if(!Directory.Exists(Root))return;
        try
        {
            GuardPaths.ValidateFolder(Root);
            foreach(string dir in Directory.EnumerateDirectories(Root))
            {
                if(!Guid.TryParseExact(Path.GetFileName(dir),"N",out _)||
                    Directory.GetLastWriteTimeUtc(dir)>DateTime.UtcNow.AddDays(-1))continue;
                try
                {
                    GuardPaths.ValidateFolder(dir);
                    string meta=Path.Combine(dir,"release.json");
                    GuardPaths.ValidateFile(meta);
                    if(new FileInfo(meta).Length>4096)continue;
                    var asset=JsonSerializer.Deserialize<ReleaseAsset>(File.ReadAllText(meta));
                    using var key=UpdateFeed.PublicKey();
                    if(asset==null||!asset.Authentic(key))continue;
                    string package=Path.Combine(dir,asset.Name);
                    GuardPaths.ValidateFile(package);
                    using(var stream=File.OpenRead(package))
                    {
                        asset.Verify(stream);
                        string app=Path.Combine(dir,"app");
                        if(asset.Name==UpdateFeed.Portable&&Directory.Exists(app))
                        {
                            var files=PinPackage(stream,app);
                            foreach(var item in files)item.Dispose();
                            foreach(var item in files)File.Delete(item.Name);
                            string docs=Path.Combine(app,"docs");
                            if(Directory.Exists(docs)){GuardPaths.ValidateFolder(docs);Directory.Delete(docs);}
                            Directory.Delete(app);
                        }
                    }
                    File.Delete(package);
                    File.Delete(meta);
                    Directory.Delete(dir);
                }
                catch(Exception){ /* Keep changed or busy files. */ }
            }
        }
        catch(Exception){ /* Cleanup is optional. */ }
    }

    // Only called after explicit confirmation and the final session check.
    internal static void Launch(string folder,ReleaseAsset release)
    {
        StandardAccount();
        using var key=UpdateFeed.PublicKey();
        if(!release.Authentic(key)||release.Name!=(IsMsi?UpdateFeed.Msi:UpdateFeed.Portable)||
            ReleaseVersion.Parse(release.Tag)!.Value.CompareTo(ReleaseVersion.Parse(UpdateFeed.Current)!.Value)<=0)
            throw new InvalidDataException("Expected a newer verified release.");
        string path=Path.Combine(folder,release.Name);
        GuardPaths.ValidateFile(path);
        using var file=File.OpenRead(path);
        release.Verify(file);
        if(IsMsi)
        {
            using var setup=Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"msiexec.exe")){
                UseShellExecute=false,WorkingDirectory=Environment.SystemDirectory,ArgumentList={"/i",path,"/norestart"}});
            if(setup==null)throw new IOException("Windows Installer could not start.");
            return;
        }
        // The next version runs from an isolated copy so the old folder can
        // be renamed only after a clean exit. No destination path from the feed.
        string stage=Path.Combine(folder,"app");
        var locks=PinPackage(file,stage);
        try{StartWorker(folder,stage);}
        finally{foreach(var hold in locks)hold.Dispose();}
    }
    static void StartWorker(string folder,string stage)
    {
        string channel=@"Local\PhantomGuard.Update."+Path.GetFileName(folder);
        using var ready=new EventWaitHandle(false,EventResetMode.AutoReset,channel,out bool fresh);
        if(!fresh)throw new IOException("Update already running.");
        using var self=Process.GetCurrentProcess();
        using var worker=Process.Start(new ProcessStartInfo(Path.Combine(stage,Exe)){
            WorkingDirectory=stage,UseShellExecute=false,
            ArgumentList={"--finish-portable",self.Id.ToString(),self.StartTime.ToFileTimeUtc().ToString()}});
        if(worker==null)throw new IOException("Could not start the portable updater.");
        for(int i=0;i<240;i++)
        {
            if(ready.WaitOne(250))return;
            if(worker.HasExited)break;
        }
        throw new IOException("The update could not be staged. This copy is still running.");
    }

    internal static void Replace(string target,string next,string backup,Action restart)
    {
        Directory.Move(target,backup);
        try
        {
            Directory.Move(next,target);
            restart();
        }
        catch
        {
            if(Directory.Exists(target)&&!Directory.Exists(next))Directory.Move(target,next);
            if(!Directory.Exists(target))Directory.Move(backup,target);
            throw;
        }
    }

    internal static int Finish(string pid,string started)
    {
        try
        {
            StandardAccount();
            var app=new DirectoryInfo(Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory));
            var work=app.Parent!;
            if(app.Name!="app"||!Guid.TryParseExact(work.Name,"N",out _)||!Same(work.Parent!.FullName,Root))return 1;
            GuardPaths.ValidateFolder(app.FullName);
            using var ready=EventWaitHandle.OpenExisting(@"Local\PhantomGuard.Update."+work.Name);
            using var parent=Process.GetProcessById(int.Parse(pid));
            if(parent.StartTime.ToFileTimeUtc()!=long.Parse(started)||parent.SessionId!=Process.GetCurrentProcess().SessionId||
                parent.MainModule?.FileName is not {} source||Path.GetFileName(source)!=Exe)return 1;
            string target=Path.GetDirectoryName(source)!;
            Dedicated(target);
            var current=ReleaseVersion.Parse("v"+FileVersionInfo.GetVersionInfo(source).ProductVersion?.Split('+')[0]);
            if(current==null||ReleaseVersion.Parse(UpdateFeed.Current) is not {} newer||newer.CompareTo(current.Value)<=0)return 1;
            var meta=Path.Combine(work.FullName,"release.json");
            GuardPaths.ValidateFile(meta);
            if(new FileInfo(meta).Length>4096)return 1;
            var release=JsonSerializer.Deserialize<ReleaseAsset>(File.ReadAllText(meta))!;
            using var key=UpdateFeed.PublicKey();
            if(release.Name!=UpdateFeed.Portable||release.Tag!=UpdateFeed.Current||!release.Authentic(key))return 1;
            var archive=Path.Combine(work.FullName,UpdateFeed.Portable);
            GuardPaths.ValidateFile(archive);
            using var file=File.OpenRead(archive);
            release.Verify(file);
            string next=target+".next-"+work.Name;
            Extract(file,next,release.Tag);
            Dedicated(next);
            ready.Set();
            if(!parent.WaitForExit(30000)||File.Exists(Path.Combine(GuardPaths.Profile,"reader-session.v1")))return 1;
            Dedicated(target);
            file.Position=0;
            var locks=PinPackage(file,next);
            foreach(var hold in locks)hold.Dispose();
            string backup=target+".previous-"+work.Name;
            try
            {
                Replace(target,next,backup,()=>{
                    using var child=Process.Start(new ProcessStartInfo(source){WorkingDirectory=target,UseShellExecute=false});
                    if(child==null||child.WaitForExit(2500))throw new IOException("Could not restart PhantomGuard.");
                });
            }
            catch
            {
                MessageBox.Show("The update could not finish. Review the portable folder and reopen PhantomGuard.\n"+target,
                    "PhantomGuard update",MessageBoxButton.OK,MessageBoxImage.Warning);
                return 1;
            }
            return 0;
        }
        catch(Exception){return 1;}
    }
}
