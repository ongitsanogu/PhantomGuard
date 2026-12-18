// SPDX-License-Identifier: GPL-3.0-only
using Microsoft.Win32.SafeHandles;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace PhantomGuard.Guard;

internal static class LocalFile
{
    [StructLayout(LayoutKind.Sequential)]
    struct Identity
    {
        public uint Attributes,CreatedLow,CreatedHigh,AccessLow,AccessHigh,WriteLow,WriteHigh,Volume,
            LengthHigh,LengthLow,Links,IndexHigh,IndexLow;
    }
    [DllImport("kernel32",SetLastError=true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle file,out Identity info);

    [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true)]
    internal static extern SafeFileHandle CreateFileW(string path,uint access,uint share,nint security,
        uint disposition,uint flags,nint template);

    [DllImport("kernel32",SetLastError=true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle handle,int type,ref byte disposition,int size);

    internal static string Id(SafeFileHandle handle)
    {
        if (!GetFileInformationByHandle(handle,out var info)) throw new Win32Exception();
        if(info.Links!=1 || (info.Attributes & (uint)(FileAttributes.ReparsePoint|FileAttributes.Directory|FileAttributes.System))!=0)
            throw new IOException("Only regular, single-link files are supported.");
        return $"{info.Volume:X8}-{info.IndexHigh:X8}{info.IndexLow:X8}-{info.CreatedHigh:X8}{info.CreatedLow:X8}";
    }

    // A watcher is attached to a directory object. The same path may later
    // point at a different directory while the old watcher is still running.
    internal static string FolderId(string directory)
    {
        GuardPaths.ValidateFolder(directory);
        using var handle=CreateFileW(directory,0,7,0,3,0x02200000,0);
        if(handle.IsInvalid||!GetFileInformationByHandle(handle,out var info))throw new Win32Exception();
        if(((FileAttributes)info.Attributes&(FileAttributes.Directory|FileAttributes.ReparsePoint|FileAttributes.Offline))
            !=FileAttributes.Directory)throw new IOException("Expected a regular local directory.");
        return $"{info.Volume:X8}-{info.IndexHigh:X8}{info.IndexLow:X8}";
    }

    internal static bool SameFolder(string path,string? expected)
    {
        try {return expected!=null&&FolderId(path)==expected;}
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or Win32Exception or
            System.Security.SecurityException or NotSupportedException or ArgumentException){return false;}
    }

    // Open with DELETE permission and exclusive access. FileDispositionInfo below
    // deletes the verified handle on close, never a later occupant of this path.
    internal static FileStream OpenExclusive(string file)
    {
        GuardPaths.ValidateFile(file);
        var handle=CreateFileW(file,0x80010000,0,0,3,0x00200000,0);
        if(handle.IsInvalid) throw new Win32Exception();
        try
        {
            _=Id(handle);
            return new FileStream(handle,FileAccess.Read);
        }
        catch { handle.Dispose();throw; }
    }

    internal static void RemoveVerified(FileStream stream, string id, byte[] hash)
    {
        if (Id(stream.SafeFileHandle)!=id) throw new IOException("File identity changed.");
        stream.Position=0;
        if(!CryptographicOperations.FixedTimeEquals(SHA256.HashData(stream),hash))
            throw new IOException("File contents changed.");
        byte delete=1;
        if(!SetFileInformationByHandle(stream.SafeFileHandle,4,ref delete,1)) throw new Win32Exception();
    }

    internal static string WriteNew(string path,byte[] content)
    {
        GuardPaths.ValidateFolder(Path.GetDirectoryName(path)!);
        using var s=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None);
        s.Write(content);
        s.Flush(true);
        return Id(s.SafeFileHandle);
    }
}
