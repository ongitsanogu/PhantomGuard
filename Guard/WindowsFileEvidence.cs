// SPDX-License-Identifier: GPL-3.0-only
using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace PhantomGuard.Guard;

internal readonly record struct SignatureEvidence(string Label,string? Caution);

internal static class WindowsFileEvidence
{
    // Only classify file access errors returned by Windows itself. A timeout,
    // a sharing violation or an absent file is not evidence of malware.
    internal static string? Block(Exception error)
    {
        int code=error switch
        {
            Win32Exception native=>native.NativeErrorCode,
            IOException io when ((uint)io.HResult>>16)==0x8007=>io.HResult&0xffff,
            _=>0
        };
        return code switch
        {
            225=>"Windows blocked access after reporting a virus or potentially unwanted software. Leave the file closed. Removal was not confirmed.",
            226=>"Windows reported removing the file because of a virus or potentially unwanted software. Review Windows Security.",
            _=>null
        };
    }

    internal static bool IsProgram(ReadOnlySpan<byte> data)
    {
        if(data.Length<68||!data.StartsWith("MZ"u8))return false;
        int offset=BinaryPrimitives.ReadInt32LittleEndian(data.Slice(60,4));
        return offset>=64&&offset<=data.Length-4&&data.Slice(offset,4).SequenceEqual("PE\0\0"u8);
    }

    [StructLayout(LayoutKind.Sequential)]
    struct FileInfo
    {
        internal uint Size;
        internal nint Path,Handle,Subject;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct TrustData
    {
        internal uint Size;
        internal nint Policy,Client;
        internal uint UI,Revocation,Choice;
        internal nint File;
        internal uint StateAction;
        internal nint State,Url;
        internal uint Flags,Context;
        internal nint Signature;
    }
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll",ExactSpelling=true)]
    static extern int WinVerifyTrust(nint owner,in Guid action,ref TrustData trust);

    internal static SignatureEvidence Describe(uint code)=>code switch
    {
        0=>new("Verified offline",null),
        0x800B0100=>new("No embedded signature","Windows found no embedded signature. Verify who supplied this program before opening it."),
        0x80096010=>new("Signature mismatch","The file did not match its digital signature. Leave it closed."),
        0x800B010C or 0x800B0111=>new("Signature rejected","Windows rejected the signing certificate. Leave this program closed."),
        _=>new("Unverified offline","Windows could not verify the signature offline. Check the source before opening this program.")
    };

    // WINTRUST_ACTION_GENERIC_VERIFY_V2. No UI, no state handle or online
    // certificate retrieval. Only use the handle still locked by FileReview.
    internal static SignatureEvidence Signature(string path,SafeFileHandle handle)
    {
        var action=new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
        nint name=0,infoPtr=0;
        bool held=false;
        try
        {
            handle.DangerousAddRef(ref held);
            name=Marshal.StringToCoTaskMemUni(path);
            var info=new FileInfo{Size=(uint)Marshal.SizeOf<FileInfo>(),Path=name,Handle=handle.DangerousGetHandle()};
            infoPtr=Marshal.AllocCoTaskMem((int)info.Size);
            Marshal.StructureToPtr(info,infoPtr,false);
            var data=new TrustData{Size=(uint)Marshal.SizeOf<TrustData>(),UI=2,Choice=1,File=infoPtr,Flags=0x1000};
            return Describe(unchecked((uint)WinVerifyTrust(-1,in action,ref data)));
        }
        catch(Exception ex) when(ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or
            MarshalDirectiveException or Win32Exception or InvalidOperationException or UnauthorizedAccessException)
        {return Describe(1);}
        finally
        {
            Marshal.FreeCoTaskMem(infoPtr);
            Marshal.FreeCoTaskMem(name);
            if(held)handle.DangerousRelease();
        }
    }
}
