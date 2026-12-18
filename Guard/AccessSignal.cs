// SPDX-License-Identifier: GPL-3.0-only
using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;

namespace PhantomGuard.Guard;

// A single NTFS opportunistic lock on a verified synthetic file. A break is
// evidence of conflicting access, not proof of a read or a particular reader.
internal sealed class AccessSignal : IDisposable
{
    [DllImport("kernel32",SetLastError=true)]
    static extern bool DeviceIoControl(SafeFileHandle file,uint operation,nint input,uint inSize,
        nint output,uint outSize,nint bytesWritten,nint overlapped);
    [DllImport("kernel32",SetLastError=true)]
    static extern bool CancelIoEx(SafeFileHandle file,nint overlapped);
    [DllImport("kernel32",SetLastError=true)]
    static extern bool GetOverlappedResult(SafeFileHandle file,nint overlapped,out uint bytes,bool wait);

    readonly object gate=new();
    readonly ManualResetEvent ready=new(false);
    readonly Action<bool> notify;
    SafeFileHandle? file;
    RegisteredWaitHandle? registration;
    nint memory;
    bool pending;
    bool disposed;

    internal AccessSignal(string path,string expected,Action<bool> callback)
    {
        notify=callback;
        lock(gate)
        {
            try
            {
                GuardPaths.ValidateFile(path);
                // Open existing, asynchronous, share read/write/delete, no link traversal.
                file=LocalFile.CreateFileW(path,0x80000000,7,0,3,0x40200000,0);
                if(file.IsInvalid || LocalFile.Id(file)!=expected)
                    throw new IOException("Cannot verify marker.");
                memory=Marshal.AllocHGlobal(96);
                for (int i=0;i<96;i+=4) Marshal.WriteInt32(memory,i,0);
                // OVERLAPPED: Internal, InternalHigh, 8-byte offset, event handle
                Marshal.WriteIntPtr(memory,2*IntPtr.Size+8,ready.SafeWaitHandle.DangerousGetHandle());
                var input=memory+40;
                Marshal.WriteInt16(input,0,1);
                Marshal.WriteInt16(input,2,12);
                Marshal.WriteInt32(input,4,7);
                Marshal.WriteInt32(input,8,1);
                var output=memory+64;
                Marshal.WriteInt16(output,0,1);
                Marshal.WriteInt16(output,2,24);
                if(DeviceIoControl(file,0x00090240,input,12,output,24,0,memory) || Marshal.GetLastWin32Error()!=997)
                    throw new IOException("Access notifications unavailable. Close apps using the marker or choose local NTFS storage.");
                pending=true;
                registration=ThreadPool.RegisterWaitForSingleObject(ready,Complete,null,Timeout.Infinite,true);
            }
            catch { Dispose();throw; }
        }
    }

    void Complete(object? state,bool timeout)
    {
        bool ok;
        lock(gate)
        {
            if(disposed) return;
            ok=GetOverlappedResult(file!,memory,out _,true);
            pending=false;
            Dispose(); // Release the handle before logging or doing application work.
        }
        notify(ok);
    }

    public void Dispose()
    {
        lock(gate)
        {
            if(disposed) return;
            disposed=true;
            registration?.Unregister(null);
            if(pending)
            {
                CancelIoEx(file!,memory);
                GetOverlappedResult(file!,memory,out _,true);
            }
            file?.Dispose();
            ready.Dispose();
            if(memory!=0) Marshal.FreeHGlobal(memory);
        }
    }
}
