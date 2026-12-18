// SPDX-License-Identifier: GPL-3.0-only
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace PhantomGuard.Guard;

public record Held(Guid Key,string Name,long Size,DateTimeOffset When,bool IsReadable=true,bool MatchCopies=false);
public record Candidate(string File,string Identity,long Size,long LastWrite,string? Digest=null);

// Only manual holds become local match rules. A repeat download never extends
// the lifetime of a rule after the user removes the original from quarantine.
public sealed class Vault
{
    internal sealed record Header(Guid Key,string Origin,int Size,string Digest,DateTimeOffset When,byte[]? Zone,bool MatchCopies=false);
    public const int Limit=32*1024*1024;
    const int MaxHeader=100*1024;
    readonly string folder,inbox;
    public static string Inbox=>Path.Combine(GuardPaths.UserRoot,"Downloads");
    // Resolve only the configured name. Do not visit remote or redirected
    // locations and never expand the monitored scope without new consent.
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("shell32.dll",ExactSpelling=true)]
    static extern int SHGetKnownFolderPath(in Guid id,uint flags,nint token,out nint value);
    internal static bool? DefaultFolder(string? path)
    {
        if(string.IsNullOrEmpty(path)||!Path.IsPathFullyQualified(path))return null;
        if(path.StartsWith('\\'))return false;
        return Path.TrimEndingDirectorySeparator(path).Equals(Inbox,StringComparison.OrdinalIgnoreCase);
    }
    public static bool? StandardDownloads()
    {
        var id=new Guid("374DE290-123F-4565-9164-39C4925E467B");
        nint value=0;
        try
        {
            if(SHGetKnownFolderPath(in id,0x4000,0,out value)!=0)return null;
            return DefaultFolder(Marshal.PtrToStringUni(value));
        }
        catch(Exception){return null;}
        finally { Marshal.FreeCoTaskMem(value); }
    }
    public Vault(string root):this(root,Inbox) {}
    internal Vault(string root,string inbox) {folder=Path.Combine(root,"Isolated");this.inbox=inbox;}
    string Container(Guid key)=>Path.Combine(folder,key.ToString("N")+".pgq");

    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct DataStream
    {
        public long Size;
        [MarshalAs(UnmanagedType.ByValTStr,SizeConst=296)] public string Name;
    }
    [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern nint FindFirstStreamW(string name,int level,out DataStream data,uint flags);
    [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool FindNextStreamW(nint find,out DataStream data);
    [DllImport("kernel32")]
    static extern bool FindClose(nint find);

    static byte[]? ZoneData(string file)
    {
        var handle=FindFirstStreamW(file,0,out var data,0);
        if(handle==-1) throw new Win32Exception();
        try
        {
            byte[]? zone=null;
            do
            {
                if(data.Name=="::$DATA")continue;
                if(!data.Name.Equals(":Zone.Identifier:$DATA",StringComparison.OrdinalIgnoreCase)||data.Size is <0 or >8192)
                    throw new IOException("Additional data streams cannot be safely preserved.");
                using var stream=File.OpenRead(file+":Zone.Identifier");
                if(stream.Length!=data.Size)throw new IOException("Origin metadata changed.");
                zone=new byte[(int)stream.Length];
                stream.ReadExactly(zone);
            }while(FindNextStreamW(handle,out data));
            if(Marshal.GetLastWin32Error()!=38) throw new Win32Exception();
            return zone;
        }
        finally { FindClose(handle); }
    }

    static void CheckDestination(string file,string inbox)
    {
        if(!GuardPaths.IsUnder(file,inbox)||Path.GetFullPath(file)!=file||file.IndexOf(':',2)>=0||
            file.Contains('~')||Path.GetFileName(file).TrimEnd(' ','.')!=Path.GetFileName(file)||
            file.Equals(Environment.ProcessPath,StringComparison.OrdinalIgnoreCase)||
            GuardPaths.IsUnder(file,AppContext.BaseDirectory))
            throw new IOException("Choose a local file in your Downloads folder, outside the app directory.");
        GuardPaths.ValidateFolder(Path.GetDirectoryName(file)!);
    }
    public static Candidate Inspect(string path)=>Inspect(path,Inbox,true);
    static Candidate Inspect(string path,string inbox,bool hash=false)
    {
        string file=Path.GetFullPath(path);
        CheckDestination(file,inbox);
        GuardPaths.ValidateFile(file);
        if((File.GetAttributes(file)&FileAttributes.ReadOnly)!=0)
            throw new IOException("This download is read-only. Leave it closed and check Windows Security.");
        using var stream=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(stream.Length>Limit || stream.Length==0) throw new IOException("Choose a nonempty download up to 32 MiB.");
        return new(file,LocalFile.Id(stream.SafeFileHandle),stream.Length,File.GetLastWriteTimeUtc(file).Ticks,
            hash?Convert.ToHexString(SHA256.HashData(stream)):null);
    }

    static byte[] Protect(byte[] bytes,Guid key)=>ProtectedData.Protect(bytes,key.ToByteArray(),DataProtectionScope.CurrentUser);
    static byte[] Open(byte[] bytes,Guid key)=>ProtectedData.Unprotect(bytes,key.ToByteArray(),DataProtectionScope.CurrentUser);

    internal static void Pack(Stream output,Guid key,string origin,byte[] content,byte[]? zone,bool matchCopies=false)
    {
        var header=new Header(key,origin,content.Length,Convert.ToHexString(SHA256.HashData(content)),DateTimeOffset.Now,zone,matchCopies);
        byte[] meta=Protect(JsonSerializer.SerializeToUtf8Bytes(header),key);
        using var writer=new BinaryWriter(output,Encoding.UTF8,true);
        writer.Write(meta.Length);
        writer.Write(meta);
        writer.Write(Protect(content,key));
    }
    internal static Header ReadHeader(Stream input,Guid key)
    {
        using var reader=new BinaryReader(input,Encoding.UTF8,true);
        int size=reader.ReadInt32();
        if(size<1||size>MaxHeader)throw new InvalidDataException("Invalid quarantine metadata.");
        var h=JsonSerializer.Deserialize<Header>(Open(reader.ReadBytes(size),key));
        if(h==null||h.Key!=key||h.Size<1||h.Size>Limit||string.IsNullOrEmpty(h.Origin)||
            h.Digest==null||h.Digest.Length!=64||h.Zone?.Length>8192)
            throw new InvalidDataException("This item could not be verified.");
        return h;
    }

    internal static byte[] ReadData(Stream input,Header header)
    {
        long left=input.Length-input.Position;
        if(left<1||left>Limit+MaxHeader)throw new InvalidDataException("Invalid quarantine item.");
        var cipher=new byte[left];
        input.ReadExactly(cipher);
        var data=Open(cipher,header.Key);
        if(data.Length!=header.Size||Convert.ToHexString(SHA256.HashData(data))!=header.Digest)
        {
            CryptographicOperations.ZeroMemory(data);
            throw new InvalidDataException("Verification failed.");
        }
        return data;
    }

    public IReadOnlyList<Held> Items()
    {
        var items=new List<Held>();
        if(!Directory.Exists(folder))return items;
        GuardPaths.ValidateFolder(folder);
        foreach(var file in Directory.EnumerateFiles(folder,"*.pgq"))
        {
            if(!Guid.TryParseExact(Path.GetFileNameWithoutExtension(file),"N",out var key))continue;
            try
            {
                GuardPaths.ValidateFile(file);
                using var input=File.OpenRead(file);
                var h=ReadHeader(input,key);
                items.Add(new(key,DownloadReport.Display(Path.GetFileName(h.Origin)),h.Size,h.When,true,h.MatchCopies));
            }
            catch(Exception) {items.Add(new(key,"Unreadable item",0,DateTimeOffset.MinValue,false));}
        }
        return items.OrderByDescending(item=>item.When).ToArray();
    }

    internal sealed record ManualIndex(HashSet<string> Digests,bool Complete)
    {
        internal bool? Contains(string digest)=>Digests.Contains(digest)?true:Complete?false:null;
    }

    internal bool? Matches(string digest)=>ManualHolds().Contains(digest);
    // One temporary index per file check, never cached between decisions.
    // A ZIP with 24 members should not need 25 passes over the encrypted vault.
    internal ManualIndex ManualHolds()
    {
        var digests=new HashSet<string>(StringComparer.Ordinal);
        if(!Directory.Exists(folder))return new(digests,true);
        bool complete=true;
        try
        {
            GuardPaths.ValidateFolder(folder);
            foreach(var file in Directory.EnumerateFiles(folder,"*.pgq"))
            {
                if(!Guid.TryParseExact(Path.GetFileNameWithoutExtension(file),"N",out var key))continue;
                try
                {
                    GuardPaths.ValidateFile(file);
                    using var input=File.OpenRead(file);
                    var header=ReadHeader(input,key);
                    if(header.MatchCopies)digests.Add(header.Digest);
                }
                catch(Exception){complete=false;}
            }
        }
        catch(Exception){complete=false;}
        return new(digests,complete);
    }

    public void Isolate(Candidate approved)=>Isolate(approved,false);
    internal void Isolate(Candidate approved,bool automatic)
    {
        if(automatic&&(approved.Digest==null||!(DownloadWatch.Eligible(approved.File)||ArchiveReview.Supported(approved.File))||
            !string.Equals(Path.GetDirectoryName(approved.File),inbox,StringComparison.OrdinalIgnoreCase)))
            throw new IOException("Not eligible for automatic quarantine.");
        if(Inspect(approved.File,inbox)!=(approved with {Digest=null}))throw new IOException("File changed. Choose it again.");
        byte[]? zone=ZoneData(approved.File);
        GuardPaths.EnsureFolder(folder);
        using var input=LocalFile.OpenExclusive(approved.File);
        if(LocalFile.Id(input.SafeFileHandle)!=approved.Identity||input.Length!=approved.Size)
            throw new IOException("File changed. Choose it again.");
        var key=Guid.NewGuid();
        var data=new byte[input.Length];
        try
        {
            input.ReadExactly(data);
            if(approved.Digest!=null&&Convert.ToHexString(SHA256.HashData(data))!=approved.Digest)
                throw new IOException("Contents changed since the scan. Scan this file again.");
            string stored=Container(key);
            using var output=new FileStream(stored,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None);
            Pack(output,key,approved.File,data,zone,!automatic);
            output.Flush(true);
            output.Position=0;
            var header=ReadHeader(output,key);
            var verified=ReadData(output,header);
            try
            {
                if(!CryptographicOperations.FixedTimeEquals(data,verified))throw new IOException("Original file retained.");
            }
            finally { CryptographicOperations.ZeroMemory(verified); }
            LocalFile.RemoveVerified(input,approved.Identity,SHA256.HashData(data));
        }
        finally {CryptographicOperations.ZeroMemory(data);ScanMemory.Released(4L*data.Length);}
    }

    public void Resolve(Held selected,bool restore)
    {
        if(!selected.IsReadable)throw new InvalidDataException("Unreadable item retained.");
        using var input=LocalFile.OpenExclusive(Container(selected.Key));
        var h=ReadHeader(input,selected.Key);
        if(h.When!=selected.When || DownloadReport.Display(Path.GetFileName(h.Origin))!=selected.Name || h.Size!=selected.Size ||
            input.Length>Limit+2*MaxHeader) throw new IOException("Selection changed.");
        var data=ReadData(input,h);
        try
        {
            if(restore)
            {
                CheckDestination(h.Origin,inbox);
                if(Path.Exists(h.Origin))throw new IOException("A file already occupies the original location. Nothing was overwritten.");
                string staged=Path.Combine(Path.GetDirectoryName(h.Origin)!,Guid.NewGuid().ToString("N")+".pgrestore");
                string id=LocalFile.WriteNew(staged,data);
                try
                {
                    var zone=h.Zone is { Length:>0 } ? h.Zone : Encoding.ASCII.GetBytes("[ZoneTransfer]\r\nZoneId=3\r\n");
                    using(var ads=new FileStream(staged+":Zone.Identifier",FileMode.CreateNew,FileAccess.Write,FileShare.None))
                    { ads.Write(zone); ads.Flush(true); }
                    using(var verify=File.OpenRead(staged))
                        if(LocalFile.Id(verify.SafeFileHandle)!=id||Convert.ToHexString(SHA256.HashData(verify))!=h.Digest||
                            ZoneData(staged) is not {} actual||!actual.AsSpan().SequenceEqual(zone))
                            throw new IOException("Restored file could not be verified.");
                    File.Move(staged,h.Origin,false);
                }
                catch
                {
                    // A failed restore must not leave a second unprotected copy
                    // behind. Never delete a replacement or altered file.
                    try
                    {
                        if(File.Exists(staged))
                        {
                            using var leftover=LocalFile.OpenExclusive(staged);
                            if(leftover.Length==data.Length)LocalFile.RemoveVerified(leftover,id,SHA256.HashData(data));
                        }
                    }
                    catch(Exception){throw new IOException("Restore interrupted. Keep the temporary .pgrestore file closed. The encrypted copy was retained.");}
                    throw;
                }
            }
            input.Position=0;
            var hash=SHA256.HashData(input);
            LocalFile.RemoveVerified(input,LocalFile.Id(input.SafeFileHandle),hash);
        }
        finally {CryptographicOperations.ZeroMemory(data);ScanMemory.Released(2L*data.Length);}
    }
}
