// SPDX-License-Identifier: GPL-3.0-only
using Microsoft.Win32.SafeHandles;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

namespace PhantomGuard.Guard;

internal sealed partial class ReaderBoundary
{
    // No target selector. Only this monitor's live Security events can enter
    // this path. Never accept a process, executable or verdict from the UI.
    sealed partial class ConfirmedReader : IReaderHold
    {
        public ReaderId Identity {get;}
        public SecurityIdentifier Owner {get;}
        public string Reason {get;}
        readonly SafeProcessHandle process;
        readonly FileStream image;
        readonly FileReview evidence;
        SafeFileHandle? state;
        ConfirmedReader(ReaderId id,SecurityIdentifier owner,string reason,SafeProcessHandle process,FileStream image,FileReview evidence)
            =>(Identity,Owner,Reason,this.process,this.image,this.evidence)=(id,owner,reason,process,image,evidence);
        [DllImport("kernel32.dll")] static extern SafeProcessHandle OpenProcess(uint rights,bool inherit,int id);
        [DllImport("kernel32.dll")] static extern bool IsProcessCritical(SafeProcessHandle app,out bool critical);
        [DllImport("kernel32.dll")] static extern bool GetProcessTimes(SafeProcessHandle app,out long created,out long exit,out long kernel,out long user);
        [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(SafeProcessHandle app,uint timeout);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]
        static extern bool QueryFullProcessImageName(SafeProcessHandle app,uint flags,StringBuilder name,ref int length);
        [DllImport("advapi32.dll")] static extern bool OpenProcessToken(SafeProcessHandle process,uint rights,out SafeAccessTokenHandle token);

        // Windows 11 state-change objects balance the suspension on handle
        // close, including unexpected termination of the owner. Never suspend
        // threads separately or fall back to an unbounded process-wide hold.
        [DllImport("ntdll.dll")] static extern int NtCreateProcessStateChange(out SafeFileHandle state,uint access,nint attributes,SafeProcessHandle app,uint reserved);
        [DllImport("ntdll.dll")] static extern int NtChangeProcessState(SafeFileHandle state,SafeProcessHandle app,uint change,nint data,nuint length,uint reserved);

        public static ConfirmedReader? Verify(ProcessObservation last,ReaderId id,Vault vault)
        {
            if(!EligibleLocation(id.Image)||last.Identify()!=id||Vault.StandardDownloads()!=true)return null;
            GuardPaths.ValidateFile(id.Image);
            FileStream? file=new(id.Image,FileMode.Open,FileAccess.Read,FileShare.Read);
            SafeProcessHandle? handle=null;
            try
            {
                string key=LocalFile.Id(file.SafeFileHandle);
                var check=last is ReadEvent?FileReview.ForReader(id.Image,vault):FileReview.Read(id.Image,vault,archives:false);
                if(!check.Hold||!check.Runnable||check.File.Identity!=key||!check.StillMatches()||
                   last.Identify()!=id||DateTime.UtcNow-last.Utc>TimeSpan.FromSeconds(8))return null;
                if(check.Antivirus!=BufferVerdict.Malware&&vault.Matches(check.File.Digest!)!=true)return null;
                handle=OpenProcess(0x101A00,false,id.Pid);
                if(handle.IsInvalid||!IsProcessCritical(handle,out bool critical)||critical||
                    !GetProcessTimes(handle,out long created,out _,out _,out _)||DateTime.FromFileTimeUtc(created).Ticks!=id.Started)return null;
                var path=new StringBuilder(32768);
                int max=path.Capacity;
                if(!QueryFullProcessImageName(handle,0,path,ref max)||
                    !string.Equals(path.ToString(),id.Image,last is RunningDownload?StringComparison.Ordinal:StringComparison.OrdinalIgnoreCase))return null;
                if(!OpenProcessToken(handle,8,out var token))return null;
                using(token)
                using(var owner=new WindowsIdentity(token.DangerousGetHandle()))
                using(var self=WindowsIdentity.GetCurrent())
                {
                    if(owner.IsSystem||owner.User==null||self.User==null||!owner.User.Equals(self.User)||last.Identify()!=id)return null;
                    var item=new ConfirmedReader(id,owner.User,check.Antivirus==BufferVerdict.Malware?
                        "Windows antivirus detection":"Exact match to a manual hold",handle,file,check);
                    handle=null;file=null;
                    return item;
                }
            }
            finally{file?.Dispose();handle?.Dispose();}
        }

        [StructLayout(LayoutKind.Sequential)]
        struct BasicInfo
        {
            public long Created,Accessed,Written,Changed;
            public uint Attributes;
        }
        [DllImport("kernel32.dll")]
        static extern bool GetFileInformationByHandleEx(SafeFileHandle file,int kind,out BasicInfo info,uint size);

        public bool ReadyForDownload(RunningDownload launch,Vault vault,DateTime armed)
        {
            if(!launch.Fresh(Identity,armed,DateTime.UtcNow)||!EligibleLocation(Identity.Image)||
               Vault.StandardDownloads()!=true||!evidence.StillMatches()||
               !GetFileInformationByHandleEx(image.SafeFileHandle,0,out var info,(uint)Marshal.SizeOf<BasicInfo>())||
               info.Created<=0||info.Changed<=0||info.Written<=0||
               DateTime.FromFileTimeUtc(info.Written).Ticks!=evidence.File.LastWrite||
               !launch.Confirmed(Identity,evidence,LocalFile.Id(image.SafeFileHandle),
                   DateTime.FromFileTimeUtc(info.Created).Ticks,DateTime.FromFileTimeUtc(info.Changed).Ticks,
                   evidence.Match==true&&vault.Matches(evidence.File.Digest!)==true))return false;
            if(!IsProcessCritical(process,out bool critical)||critical||!OpenProcessToken(process,8,out var token))return false;
            using(token)
            using(var owner=new WindowsIdentity(token.DangerousGetHandle()))
            using(var self=WindowsIdentity.GetCurrent())
            {
                if(owner.IsSystem||owner.User==null||self.User==null||!Owner.Equals(owner.User)||!Owner.Equals(self.User))return false;
            }
            return launch.Identify()==Identity&&Alive&&launch.Fresh(Identity,armed,DateTime.UtcNow);
        }

        public bool Alive=>WaitForSingleObject(process,0) switch
        {
            258=>true,0=>false,_=>throw new IOException("Cannot verify reader lifetime.")
        };
        public bool Unique()
        {
            var apps=Process.GetProcessesByName(Path.GetFileNameWithoutExtension(Identity.Image));
            try{return apps.Length==1&&apps[0].Id==Identity.Pid&&Alive;}
            finally{foreach(var app in apps)app.Dispose();}
        }
        public bool Paused=>state is {IsClosed:false,IsInvalid:false}&&Alive;
        public void Pause()
        {
            if(!Alive||state!=null)return;
            if(NtCreateProcessStateChange(out var hold,1,0,process,0)<0){hold?.Dispose();return;}
            try
            {
                if(NtChangeProcessState(hold,process,0,0,0,0)>=0)state=hold;
            }
            finally{if(state==null)hold.Dispose();}
        }
        public void Resume(){state?.Dispose();state=null;}
        public void Dispose(){Resume();process.Dispose();image.Dispose();}
    }

    internal static bool EligibleLocation(string path)=>EligibleLocation(path,AppContext.BaseDirectory);
    internal static bool EligibleLocation(string path,string installFolder)=>
        Path.IsPathFullyQualified(path)&&!path.StartsWith('\\')&&path.IndexOf(':',2)<0&&
        Path.GetExtension(path).Equals(".exe",StringComparison.OrdinalIgnoreCase)&&
        string.Equals(Path.GetDirectoryName(path),Vault.Inbox,StringComparison.OrdinalIgnoreCase)&&
        string.Equals(Path.GetFullPath(path),path,StringComparison.OrdinalIgnoreCase)&&
        !GuardPaths.IsUnder(path,installFolder)&&
        !string.Equals(path,Environment.ProcessPath,StringComparison.OrdinalIgnoreCase)&&
        !string.Equals(Path.GetFileName(path),"PhantomGuard.exe",StringComparison.OrdinalIgnoreCase);
}
