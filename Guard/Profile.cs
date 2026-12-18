// SPDX-License-Identifier: GPL-3.0-only
using System.Text.Json;
using System.Text.Json.Serialization;
using System.IO;

namespace PhantomGuard.Guard;

public enum Preset { Balanced, Strict, Observe }
public enum Kind { System, Decoy, SignIn, Defender, Scan, Vault, Test, Download }
public enum Level { Info, Review, Warning }
public enum Location { Private, Documents, Desktop }
public enum Bait
{
    Wallet, Passwords, Notes,
    SeedPhrase, Mnemonic, RecoveryPhrase, WalletRecovery, ColdStorage,
    BackupCodes, RecoveryCodes, TwoFactor, AccountRecovery, EmailBackup,
    PasswordExport, Logins, Bookmarks, AccountExport, BrowserBackup,
    Portfolio, ExchangeNotes, TaxRecords, Finance, Savings,
    CookieText, CookieArchive, DiscordNote, DiscordArchive, Sessions
}
public sealed record Entry(DateTimeOffset When, Kind Kind, Level Level, string Title, string Detail,
    [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] ScanReport? Report=null,
    [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] DownloadReport? Download=null)
{
    // Informational foreground scans and routine file accesses do not fill the inbox.
    [JsonIgnore] internal bool NeedsReview=>Level==Level.Warning||Level==Level.Review&&
        (Kind!=Kind.Scan||Report==null||Report.Outcome is ScanOutcome.Incomplete or ScanOutcome.Unverified||
            Report.RiskFound);
}
public sealed record Preference
{
    public bool Configured { get; init; }
    public bool ChoseSetup { get; init; }
    public bool Monitoring { get; init; } = true;
    public DateTimeOffset? ResumeAt { get; init; }
    public Preset Mode { get; init; }
    public bool StartWithWindows { get; init; } = true;
    public bool StartupChosen { get; init; }
    public bool StartInTray { get; init; } = true;
    [JsonIgnore] public bool WantsStartup=>StartWithWindows&&(Configured||StartupChosen);
    [JsonIgnore] public bool CanStartInTray=>Configured&&Tray&&StartInTray;
    public bool Tray { get; init; } = true;
    public bool Gaming { get; init; } = true;
    public bool Motion { get; init; } = true;
    public bool Alerts { get; init; } = true;
    public bool StartupWatch { get; init; } = true;
    public bool CompareSignIn { get; init; }
    public bool Audit { get; init; }
    public bool Downloads { get; init; }
    public bool AutoQuarantine { get; init; }
    public bool CatchUp { get; init; }
    public bool InspectArchives { get; init; }
    public bool RepairDecoys { get; init; }
    public bool DailyTest { get; init; }
    [JsonIgnore] public bool CanQuarantine=>Active&&Downloads&&AutoQuarantine&&Mode!=Preset.Observe;
    public bool DefenderWatch { get; init; } = true;
    public int Days { get; init; } = 30;
    public Location Place { get; init; }
    public Bait[] Decoys { get; init; } = [Bait.Wallet,Bait.Passwords,Bait.Notes];
    public int GroupSeconds { get; init; } = 30;
    public int Threshold { get; init; } = 2;
    public int LoginSeconds { get; init; } = 45;
    public int Cooldown { get; init; } = 20;
    public bool WarningsOnly { get; init; }
    public bool MinimalHistory { get; init; }
    public bool CheckReaders { get; init; }
    public bool Advanced { get; init; }
    [JsonIgnore] public bool Active => Configured && Monitoring;
    [JsonIgnore] public bool Automatic=>Downloads&&AutoQuarantine&&CatchUp&&InspectArchives&&DailyTest&&
        (Decoys.Length==0||RepairDecoys);

    // Only the explicit Automatic protection action opts into these policies.
    // A prior installation's decoy selection, start-at-login and privacy choices survive.
    public Preference WithAutomation()=>this with {
        Configured=true,ChoseSetup=true,Monitoring=true,ResumeAt=null,
        Mode=Mode==Preset.Observe?Preset.Balanced:Mode,
        Decoys=Configured?Decoys:Templates.Full(),
        StartWithWindows=Configured||StartupChosen?StartWithWindows:true,
        Downloads=true,AutoQuarantine=true,CatchUp=true,InspectArchives=true,
        RepairDecoys=true,DailyTest=true,CompareSignIn=StartupWatch
    };

    public Preference WithoutDownloads()=>this with {
        Downloads=false,CatchUp=false,AutoQuarantine=false,InspectArchives=false
    };
}
public static class GuardPaths
{
    public const string Brand = "PhantomGuard";
    public static string Profile => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),Brand);
    public static string UserRoot => Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    public static string Folder(Location place, string root)
    {
        if (place == Location.Private) return Path.Combine(root,"Backups");
        var home = Environment.GetFolderPath(place == Location.Desktop
            ? Environment.SpecialFolder.DesktopDirectory : Environment.SpecialFolder.MyDocuments);
        if (!IsUnder(home,UserRoot) || IsCloud(home)) throw new IOException("Choose a local folder outside cloud sync.");
        return Path.Combine(home,"PhantomGuard Backups");
    }
    public static bool IsCloud(string path)
    {
        if (path.Split('\\').Any(part => part.StartsWith("OneDrive",StringComparison.OrdinalIgnoreCase))) return true;
        foreach (var name in new[] {"OneDrive","OneDriveConsumer","OneDriveCommercial"})
            if (Environment.GetEnvironmentVariable(name) is {Length:>0} p && (path.Equals(p,StringComparison.OrdinalIgnoreCase) || IsUnder(path,p))) return true;
        return false;
    }
    public static bool IsUnder(string file, string dir) => Path.IsPathFullyQualified(file) && Path.IsPathFullyQualified(dir)
        && Path.GetFullPath(file).StartsWith(Path.TrimEndingDirectorySeparator(Path.GetFullPath(dir))+"\\",StringComparison.OrdinalIgnoreCase);

    public static void ValidateFolder(string dir)
    {
        if (!Path.IsPathFullyQualified(dir) || dir.StartsWith('\\') || dir.IndexOf(':',2)>=0 ||
            new DriveInfo(Path.GetPathRoot(dir)!).DriveType != DriveType.Fixed || IsCloud(dir))
            throw new IOException("A local, non-synced folder on a fixed drive is required.");
        for (var item=new DirectoryInfo(dir);item!=null;item=item.Parent)
        {
            if (!item.Exists) throw new IOException("Folder is unavailable.");
            if ((item.Attributes & (FileAttributes.ReparsePoint|FileAttributes.Offline))!=0)
                throw new IOException("Linked or offline folders are excluded.");
        }
    }

    public static void EnsureFolder(string dir)
    {
        if (!Directory.Exists(dir))
        {
            ValidateFolder(Path.GetDirectoryName(dir)!);
            Directory.CreateDirectory(dir);
        }
        ValidateFolder(dir);
    }
    public static void ValidateFile(string file)
    {
        ValidateFolder(Path.GetDirectoryName(file)!);
        if (file.IndexOf(':',2)>=0 || (File.GetAttributes(file) & (FileAttributes.Directory|FileAttributes.Offline
            |FileAttributes.System|FileAttributes.ReparsePoint|FileAttributes.Encrypted|FileAttributes.Device)) != 0)
            throw new IOException("Select a regular local file.");
    }
}

internal static class LocalData
{
    static readonly JsonSerializerOptions Options = new() {
        Converters={new JsonStringEnumConverter()}, WriteIndented=true
    };

    internal static T Read<T>(string file,T fallback)
    {
        if (!File.Exists(file)) return fallback;
        GuardPaths.ValidateFile(file);
        using var source=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read);
        if (source.Length>256*1024)throw new InvalidDataException("Unexpected settings size.");
        return JsonSerializer.Deserialize<T>(source,Options) ?? throw new InvalidDataException("Empty settings.");
    }

    // Keep an unreadable profile file intact until setup explicitly replaces it.
    // Reject a changed source so a concurrent repair is never casually lost.
    internal static string RecoveryStamp(string file)
    {
        GuardPaths.ValidateFile(file);
        using var stream=File.OpenRead(file);
        if(stream.Length>1024*1024)throw new IOException("Settings exceed the recovery size limit. Keep a backup of this profile before repairing it.");
        return LocalFile.Id(stream.SafeFileHandle)+":"+Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(stream));
    }

    internal static void Backup(string file,string expected)
    {
        if(RecoveryStamp(file)!=expected)throw new IOException("Settings changed while you were reviewing them. Restart PhantomGuard.");
        var target=file+"."+Guid.NewGuid().ToString("N")+".backup";
        File.Copy(file,target,false);
        if(RecoveryStamp(file)!=expected)throw new IOException("The settings changed. Restart PhantomGuard before saving.");
    }

    internal static void Save<T>(string path,T value)
    {
        var parent = Path.GetDirectoryName(path)!;
        GuardPaths.ValidateFolder(parent);
        string staged=Path.Combine(parent,Guid.NewGuid().ToString("N")+".stage");
        using (var stream=new FileStream(staged,FileMode.CreateNew,FileAccess.Write,FileShare.None))
        {
            JsonSerializer.Serialize(stream,value,Options);
            stream.Flush(true);
        }
        File.Move(staged,path,true);
    }
}

public enum StartupState { Missing, Registered, OtherCopy, Conflict, Unavailable }
public sealed record StartupInfo(StartupState State,string? Target=null);

public static class Login
{
    public const string LinkName="PhantomGuard - Start at sign-in.lnk";
    const string Caption="Start PhantomGuard monitoring for this account";
    static string Startup => Environment.GetFolderPath(Environment.SpecialFolder.Startup);
    internal static string Shortcut => Path.IsPathFullyQualified(Startup)?Path.Combine(Startup,LinkName):string.Empty;
    static dynamic OpenLink(string location)
    {
        var type=Type.GetTypeFromProgID("WScript.Shell") ?? throw new InvalidOperationException("Startup shortcuts unavailable. Turn off Start with Windows.");
        dynamic shell=Activator.CreateInstance(type)!;
        return shell.CreateShortcut(location);
    }

    internal static void WriteLink(string location,string program)
    {
        if(Path.Exists(location))throw new IOException("Startup shortcut already exists.");
        dynamic link=OpenLink(location);
        link.TargetPath=program;
        link.WorkingDirectory=Path.GetDirectoryName(program);
        link.Arguments="--tray";
        link.Description=Caption;
        link.Save();
    }
    internal static bool Matches(string location,string program)
    {
        if(!File.Exists(location))return false;
        GuardPaths.ValidateFile(location);
        dynamic link=OpenLink(location);
        return string.Equals((string)link.TargetPath,program,StringComparison.OrdinalIgnoreCase) && (string)link.Arguments=="--tray";
    }
    internal static StartupInfo Inspect(string path,string program)
    {
        try
        {
            if(!Path.IsPathFullyQualified(path))return new(StartupState.Unavailable);
            GuardPaths.ValidateFolder(Path.GetDirectoryName(path)!);
            if(!Path.Exists(path))return new(StartupState.Missing);
            GuardPaths.ValidateFile(path);
            dynamic link=OpenLink(path);
            string target=(string)link.TargetPath;
            if((string)link.Arguments!="--tray"||(string)link.Description!=Caption||
                !Path.IsPathFullyQualified(target)||target.StartsWith('\\')||
                !string.Equals(Path.GetFileName(target),Path.GetFileName(program),StringComparison.OrdinalIgnoreCase))
                return new(StartupState.Conflict);
            return new(string.Equals(target,program,StringComparison.OrdinalIgnoreCase)?
                StartupState.Registered:StartupState.OtherCopy,target);
        }
        catch(Exception){return new(StartupState.Unavailable);}
    }
    public static bool Registered=>Inspect(Shortcut,Environment.ProcessPath!).State==StartupState.Registered;

    // The Settings screen must explicitly confirm a switch between portable copies.
    // Never replace a foreign entry, even if it uses our filename.
    internal static void Set(string path,string program,bool enabled,string? switchFrom=null)
    {
        var prior=Inspect(path,program);
        if(prior.State==StartupState.Unavailable)
            throw new IOException("Windows startup is unavailable. Check access to your Startup folder.");
        if(!enabled)
        {
            if(prior.State==StartupState.Registered)File.Delete(path);
            return;
        }
        if(prior.State==StartupState.Registered)return;
        if(prior.State==StartupState.Conflict||prior.State==StartupState.OtherCopy&&
           !string.Equals(prior.Target,switchFrom,StringComparison.OrdinalIgnoreCase))
            throw new IOException("Another startup entry exists. Review Start with Windows in Settings.");
        string staged=Path.Combine(Path.GetDirectoryName(path)!,Guid.NewGuid().ToString("N")+".lnk");
        try
        {
            WriteLink(staged,program);
            if(Inspect(staged,program).State!=StartupState.Registered||Inspect(path,program)!=prior)
                throw new IOException("Could not verify the startup shortcut. Please try again.");
            File.Move(staged,path,prior.State==StartupState.OtherCopy);
        }
        finally {if(File.Exists(staged))File.Delete(staged);}
    }
}
