// SPDX-License-Identifier: GPL-3.0-only
using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace PhantomGuard.Guard;

internal sealed partial class ReaderBoundary
{
    // One dynamic filtering session per verified incident. No persistent or
    // unscoped rules and no changes to adapter state or firewall defaults.
    sealed class NetworkLease : SafeHandleZeroOrMinusOneIsInvalid, IReaderNetwork
    {
        NetworkLease():base(true){}
        protected override bool ReleaseHandle()=>FwpmEngineClose0(handle)==0;

        [StructLayout(LayoutKind.Explicit,Size=72)]
        struct Session
        {
            [FieldOffset(32)] public uint Flags;
            [FieldOffset(36)] public uint Timeout;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct Blob { public uint Size; public nint Data; }
        [StructLayout(LayoutKind.Explicit,Size=40)]
        struct Condition
        {
            [FieldOffset(0)] public Guid Field;
            [FieldOffset(24)] public uint Type;
            [FieldOffset(32)] public nint Data;
        }
        [StructLayout(LayoutKind.Explicit,Size=200)]
        struct Filter
        {
            [FieldOffset(16)] public nint Name;
            [FieldOffset(64)] public Guid Layer;
            [FieldOffset(80)] public Guid Sublayer;
            [FieldOffset(112)] public uint Count;
            [FieldOffset(120)] public nint Conditions;
            [FieldOffset(128)] public uint Action;
        }
        const string Library="fwpuclnt.dll";
        [DllImport(Library)] static extern uint FwpmEngineOpen0(nint local,uint auth,nint identity,in Session options,out nint engine);
        [DllImport(Library)] static extern uint FwpmEngineClose0(nint engine);
        [DllImport(Library,CharSet=CharSet.Unicode,ExactSpelling=true)]
        static extern uint FwpmGetAppIdFromFileName0(string path,out nint app);
        [DllImport(Library)] static extern void FwpmFreeMemory0(ref nint pointer);
        [DllImport(Library)] static extern uint FwpmTransactionBegin0(NetworkLease engine,uint flags);
        [DllImport(Library)] static extern uint FwpmTransactionCommit0(NetworkLease engine);
        [DllImport(Library)] static extern uint FwpmTransactionAbort0(NetworkLease engine);
        [DllImport(Library)] static extern uint FwpmFilterAdd0(NetworkLease engine,in Filter filter,nint sd,out ulong id);
        [DllImport(Library)] static extern uint FwpmFilterGetById0(NetworkLease engine,ulong id,out nint filter);

        static readonly Guid[] layers=[
            new("c38d57d1-05a7-4c33-904f-7fbceee60e82"),new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4"),
            new("e1cd9fe7-f4b5-4273-96c0-592e487b8650"),new("a3b42c97-9f04-4672-b87e-cee9c483257f")];
        readonly List<ulong> ids=new();
        static void Check(uint status)
        {
            if(status!=0)throw new IOException($"Windows filtering error 0x{status:X8}.");
        }
        public bool Installed()
        {
            if(IsClosed||ids.Count!=4)return false;
            foreach(var id in ids)
            {
                if(FwpmFilterGetById0(this,id,out var data)!=0)return false;
                try
                {
                    var rule=Marshal.PtrToStructure<Filter>(data);
                    if(rule.Count!=2||rule.Action!=4097)return false;
                }
                finally{FwpmFreeMemory0(ref data);}
            }
            return true;
        }

        public static NetworkLease Create(ConfirmedReader reader)
        {
            if(RuntimeInformation.ProcessArchitecture!=Architecture.X64)throw new PlatformNotSupportedException();
            var lease=new NetworkLease();
            nint app=0,conditions=0,descriptor=0,bytes=0,label=0;
            try
            {
                Check(FwpmEngineOpen0(0,10,0,new Session{Flags=1,Timeout=2500},out var session));
                lease.SetHandle(session);
                Check(FwpmGetAppIdFromFileName0(reader.Identity.Image,out app));
                if(app==0||Marshal.PtrToStructure<Blob>(app).Size<4)throw new IOException("Missing Windows app identity.");
                var sd=new RawSecurityDescriptor("O:SYG:SYD:(A;;CC;;;"+reader.Owner.Value+")");
                var binary=new byte[sd.BinaryLength];
                sd.GetBinaryForm(binary,0);
                bytes=Marshal.AllocHGlobal(binary.Length);
                Marshal.Copy(binary,0,bytes,binary.Length);
                descriptor=Marshal.AllocHGlobal(Marshal.SizeOf<Blob>());
                Marshal.StructureToPtr(new Blob{Size=(uint)binary.Length,Data=bytes},descriptor,false);
                conditions=Marshal.AllocHGlobal(80);
                Marshal.StructureToPtr(new Condition{Field=new("d78e1e87-8644-4ea5-9437-d809ecefc971"),Type=12,Data=app},conditions,false);
                Marshal.StructureToPtr(new Condition{Field=new("af043a0a-b34d-4f86-979c-c90371af6e66"),Type=14,Data=descriptor},conditions+40,false);
                label=Marshal.StringToHGlobalUni("PhantomGuard | temporary reader restriction");
                Check(FwpmTransactionBegin0(lease,0));
                try
                {
                    foreach(var layer in layers)
                    {
                        var rule=new Filter{Name=label,Layer=layer,Sublayer=new("eebecc03-ced4-4380-819a-2734397b2b74"),
                            Count=2,Conditions=conditions,Action=4097};
                        Check(FwpmFilterAdd0(lease,rule,0,out var id));
                        lease.ids.Add(id);
                    }
                    Check(FwpmTransactionCommit0(lease));
                }
                catch{FwpmTransactionAbort0(lease);throw;}
                if(!lease.Installed())throw new IOException("Cannot verify installed network filters.");
                return lease;
            }
            catch{lease.Dispose();throw;}
            finally
            {
                if(app!=0)FwpmFreeMemory0(ref app);
                foreach(var ptr in new[]{conditions,descriptor,bytes,label})if(ptr!=0)Marshal.FreeHGlobal(ptr);
            }
        }
    }
}
