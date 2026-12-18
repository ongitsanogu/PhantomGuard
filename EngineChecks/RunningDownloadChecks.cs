// SPDX-License-Identifier: GPL-3.0-only
using PhantomGuard.Guard;

internal static class RunningDownloadChecks
{
    sealed class Hold : IReaderHold
    {
        public bool Alive=>true;
        public bool Unique()=>true;
        public int Releases;
        public void Resume()=>Releases++;
        public void Dispose()=>Resume();
    }

    public static int Run()
    {
        void Check(bool success,string label)
        {
            if(!success)throw new Exception("FAILED: "+label);
            Console.WriteLine("OK: "+label);
        }
        bool Refused(Action action)
        {
            try{action();return false;}
            catch(InvalidOperationException){return true;}
        }
        var p=new Preference{Configured=true,Downloads=true,Decoys=[]};
        Check(RunningDownload.Allowed(p)&&RunningDownload.Allowed(p with {Mode=Preset.Strict})&&!ReaderBoundary.Allowed(p),
            "Running download mode needs no decoys and leaves reader mode unchanged");
        Check(!RunningDownload.Allowed(p with {Mode=Preset.Observe})&&!RunningDownload.Allowed(p with {Monitoring=false})&&
            !RunningDownload.Allowed(p with {Downloads=false})&&!RunningDownload.Allowed(p with {Configured=false}),
            "Require active download monitoring and an intervention preset");

        const string user="S-1-5-21-1-2-3-1001",other="S-1-5-21-1-2-3-1002",none="S-1-0-0";
        string path=Path.Combine(Vault.Inbox,"Synthetic.exe");
        var now=new DateTime(2026,1,1,0,0,10,DateTimeKind.Utc);
        var armed=now.AddSeconds(-10);
        var started=now.AddSeconds(-1);
        // No real process, registry value, connection, event log or image.
        RunningDownload? Parse(string name,object pid,string creator=user,string target=none)=>
            RunningDownload.FromFields([name,pid,creator,target],user,now);
        var launch=Parse(path,"0x12345")!;
        Check(launch is {Pid:74565}&&Parse(path,74565UL,other,user)==launch,"Read the new process ID and effective account");
        Check(Parse(path,74565,user,other)==null&&Parse(path,74565,other)==null&&Parse(path,74565,user,"")==null,
            "Reject cross-account and incomplete events");
        Check(Parse(path,4)==null&&Parse(path,Environment.ProcessId)==null&&Parse(path,ulong.MaxValue)==null&&
            Parse(path,"0xBAD!") ==null&&RunningDownload.FromFields([path,74565],user,now)==null,
            "Reject system, self, overflow and malformed launch fields");
        Check(Parse(Path.Combine(Vault.Inbox,"PhantomGuard.exe"),74565)==null&&
            Parse(Path.Combine(Vault.Inbox,"sub","Example.exe"),74565)==null&&Parse(path+":other.exe",74565)==null&&
            Parse(path+".dll",74565)==null&&Parse(Path.Combine(Vault.Inbox,"fake\u202e.exe"),74565)==null,
            "Reject own app, nested, alternate stream, DLL and misleading paths");
        var id=new ReaderId(launch.Pid,started.Ticks,path.ToUpperInvariant());
        Check(launch.Fresh(id,armed,now),"Fresh launch with matching identity");
        Check(!launch.Fresh(id with {Pid=123},armed,now)&&!launch.Fresh(id with {Image=path+"2"},armed,now)&&
            !launch.Fresh(id with {Started=now.Ticks+1},armed,now),"Reject mismatched and recycled process IDs");
        Check(!launch.Fresh(id,now,now)&&!launch.Fresh(id,armed,now.AddSeconds(8))&&
            !launch.Fresh(id,armed,now.AddTicks(-1)),"Reject starts before arming, delayed decisions and future records");
        var file=new Candidate(path,"file-id",256,started.Ticks-1,new string('A',64));
        var scan=new FileReview(file,BufferVerdict.Malware,false,null,true);
        bool Confirm(FileReview result,bool manual=false)=>launch.Confirmed(id,result,file.Identity,file.LastWrite,file.LastWrite,manual);
        Check(Confirm(scan),"Independent antivirus detection qualifies");
        var clean=scan with {Antivirus=BufferVerdict.NoDetection,Concern="Synthetic warning"};
        Check(!Confirm(clean)&&!Confirm(clean with {Antivirus=BufferVerdict.Policy})&&
            !Confirm(clean with {Antivirus=BufferVerdict.Unavailable}),"Static warning, policy and failed scan alone never qualify");
        var exact=clean with {Match=true};
        Check(Confirm(exact,true)&&!Confirm(exact)&&!Confirm(clean,true),"Manual match must still be present on recheck");
        Check(!Confirm(scan with {Runnable=false})&&!Confirm(scan with {Partial=true})&&
            !Confirm(scan with {File=file with {Digest=null}})&&!Confirm(scan with {File=file with {Size=Vault.Limit+1}}),
            "Reject partial, non-runnable, unhashed and oversized evidence");
        Check(!Confirm(scan with {File=file with {Identity="replacement"}})&&!Confirm(scan with {File=file with {File=path+"2"}})&&
            !Confirm(scan with {File=file with {LastWrite=now.Ticks}})&&
            !launch.Confirmed(id,scan,file.Identity,now.Ticks,file.LastWrite,false)&&
            !launch.Confirmed(id,scan,file.Identity,file.LastWrite,now.Ticks,false),
            "Reject switched paths, replaced IDs and post-launch image changes");
        using var session=new GuardSession(Path.Combine(AppContext.BaseDirectory,"running-"+Guid.NewGuid().ToString("N")),true);
        Check(Refused(session.StartDownloadResponse),"Fixture sessions cannot invoke native response");
        var monitor=session.StartFixtureResponse(true);
        var held=new Hold();
        monitor.FixtureHold(held,null);
        var expected=session.Response;
        Check(session.DownloadResponse&&Refused(session.StopResponse)&&held.Releases==0,"Running download uses ordinary quit protection");
        monitor.CheckCoverage(false);
        Check(!session.Response.Armed&&session.Response.Paused&&Refused(()=>session.ReleaseReader(expected))&&held.Releases==0,
            "Lost launch coverage preserves hold and invalidates old review");
        session.ReleaseReader(session.Response);
        session.StopResponse();
        Check(!session.DownloadResponse&&!session.Response.Held&&held.Releases==1,"Reviewed release closes the running download session safely");
        return 0;
    }
}
