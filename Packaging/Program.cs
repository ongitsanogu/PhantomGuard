// SPDX-License-Identifier: GPL-3.0-only
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;

var release=Path.Combine("dist",typeof(Program).Assembly.GetName().Version!.ToString(3));
var output=Path.Combine(release,"PhantomGuard");
if(!Directory.Exists(output) || !File.Exists("PhantomGuard.slnx"))
    throw new DirectoryNotFoundException("Publish the win-x64 desktop project from the solution folder first.");

void Copy(string input,string outputName)
{
    File.Copy(input,Path.Combine(output,outputName),true);
}

string nuget=Environment.GetEnvironmentVariable("NUGET_PACKAGES") ??
    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),".nuget","packages");
using var config=JsonDocument.Parse(File.ReadAllText(output+"/PhantomGuard.runtimeconfig.json"));
var versions=config.RootElement.GetProperty("runtimeOptions").GetProperty("includedFrameworks").EnumerateArray()
    .ToDictionary(item=>item.GetProperty("name").GetString()!,item=>item.GetProperty("version").GetString()!);
string Package(string name,string file)=>Path.Combine(nuget,name.ToLowerInvariant()+".runtime.win-x64",versions[name],file);
Copy(Package("Microsoft.NETCore.App","LICENSE.TXT"),"DOTNET-LICENSE.txt");
Copy(Package("Microsoft.NETCore.App","THIRD-PARTY-NOTICES.TXT"),"THIRD-PARTY-NOTICES.txt");
Copy(Package("Microsoft.WindowsDesktop.App","LICENSE"),"WINDOWSDESKTOP-LICENSE.txt");
foreach(var file in new[]{"README.md","TESTING.md","LICENSE"})Copy(file,file);
Directory.CreateDirectory(Path.Combine(output,"docs"));
Copy("docs/phantomguard.png","docs/phantomguard.png");

void Zip(string location,string root,IEnumerable<string> paths)
{
    var expected=paths.OrderBy(x=>x,StringComparer.Ordinal).ToArray();
    using(var file=new FileStream(location,FileMode.Create,FileAccess.Write,FileShare.None))
    using(var zip=new ZipArchive(file,ZipArchiveMode.Create))
    {
        foreach(string path in expected)
        {
            string relative=Path.GetRelativePath(root,path).Replace('\\','/');
            if(relative.StartsWith("../")||Path.IsPathRooted(relative))throw new IOException("Unexpected source path.");
            zip.CreateEntryFromFile(path,relative,CompressionLevel.Optimal);
        }
    }

    using var check=ZipFile.OpenRead(location);
    if(check.Entries.Count!=expected.Length)throw new IOException("Unexpected archive file count.");
    foreach(var item in check.Entries)
    {
        using var entry=item.Open();
        using var actual=File.OpenRead(Path.Combine(root,item.FullName));
        if(!SHA256.HashData(actual).SequenceEqual(SHA256.HashData(entry)))throw new IOException("Archive verification failed.");
    }
    Console.WriteLine($"Verified all {expected.Length} files in {location}.");
}

var source=new List<string>{"README.md","TESTING.md","LICENSE","PhantomGuard.slnx","Directory.Build.props",".gitignore","docs/phantomguard.png"};
source.AddRange(new[]{"SandboxLab/LaunchLab/Synthetic-3076.xml","SandboxLab/LaunchLab/Synthetic-3077.xml",
    "Desktop/UpdateKey.txt","Packaging/SignUpdate.ps1"});
foreach(var project in new[]{"Icon","Checks","EngineChecks","ContainmentChecks","SandboxLab/Control",
    "FileReportChecks","NotificationChecks","Guard","Desktop","Packaging"})
    source.AddRange(Directory.GetFiles(project).Where(name=>Path.GetExtension(name) is ".cs" or ".csproj" or ".xaml" or ".ico" or ".wxs" ||
        project=="Packaging"&&(Path.GetFileName(name) is "Build.ps1" or "Compare-Containment.ps1")));
Zip(output+"/Source.zip",".",source);
var files=Directory.GetFiles(output,"*",SearchOption.AllDirectories).Where(p=>Path.GetExtension(p)!=".pdb");
Zip(Path.Combine(release,"PhantomGuard-Portable-x64.zip"),output,files);
