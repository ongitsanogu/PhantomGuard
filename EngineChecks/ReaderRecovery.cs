// SPDX-License-Identifier: GPL-3.0-only
using PhantomGuard.Guard;

internal static class ReaderRecovery
{
    sealed class Reader : IReaderHold,IReviewedExit
    {
        internal bool? Running=true;
        internal bool Shared;
        internal int Releases;
        internal int EndRequests;
        internal bool Confirm;
        public bool EndAndConfirm(){EndRequests++;if(Confirm)Running=false;return Confirm;}
        public bool Alive=>Running??throw new IOException();
        public bool Unique()=>!Shared;
        public void Resume()=>Releases++;
        public void Dispose()=>Resume();
    }
    sealed class Filters : IReaderNetwork
    {
        internal bool Available=true;
        internal int Releases;
        public bool Installed()=>Available;
        public void Dispose()=>Releases++;
    }
    public static int Run()
    {
        void Check(bool ok,string name)
        {
            if(!ok)throw new Exception("FAILED: "+name);
            Console.WriteLine("OK: "+name);
        }
        bool Refused(Action action)
        {
            try{action();return false;}
            catch(InvalidOperationException){return true;}
        }
        string path=Path.Combine(Vault.Inbox,"Example.exe");
        Check(!ReaderBoundary.EligibleLocation(path,Vault.Inbox+Path.DirectorySeparatorChar),
            "Exclude the install directory even when installed directly in Downloads");
        Check(ReaderBoundary.EligibleLocation(path,Path.Combine(Vault.Inbox,"Elsewhere"))&&
            !ReaderBoundary.EligibleLocation(Path.Combine(Vault.Inbox,"sub","Example.exe"))&&
            !ReaderBoundary.EligibleLocation(Path.Combine(Vault.Inbox,"PhantomGuard.exe")),
            "Keep direct Downloads and self exclusions");
        using var session=new GuardSession(Path.Combine(AppContext.BaseDirectory,"reader-"+Guid.NewGuid().ToString("N")),true);
        var monitor=session.StartFixtureResponse();
        var first=new Reader();
        var filters=new Filters();
        monitor.FixtureHold(first,filters);
        var reviewed=session.Response;
        Check(Refused(session.StopResponse)&&first.Releases==0&&filters.Releases==0,"Stop refuses an unreviewed hold");
        session.ReleaseReader(reviewed);
        Check(first.Releases==1&&filters.Releases==1&&!session.Response.Held,"Release while paused closes both controls");
        var second=new Reader();
        filters=new();
        monitor.FixtureHold(second,filters);
        Check(reviewed==session.Response&&Refused(()=>session.ReleaseReader(reviewed))&&second.Releases==0&&filters.Releases==0,
            "A delayed click cannot release an identical later incident");
        var current=session.Response;
        monitor.CheckCoverage(false);
        Check(!session.Response.Armed&&session.Response.Paused&&session.Response.Filtered&&Refused(()=>session.ReleaseReader(current)),
            "Lost auditing stops new actions and requires fresh review");
        second.Shared=true;
        monitor.CheckCoverage(true);
        Check(!session.Response.Armed&&session.Response.Paused&&!session.Response.Filtered&&filters.Releases==1,
            "A shared executable name drops only the network restriction");
        session.ReleaseReader();
        Check(second.Releases==1&&!session.Response.Armed,"Harness release preserves disarmed state");
        session.StopResponse();
        Check(Refused(()=>monitor.FixtureHold(new Reader(),null)),"Stopped monitor cannot accept late work");
        monitor=session.StartFixtureResponse();
        var ending=new Reader();
        filters=new();
        monitor.FixtureHold(ending,filters);
        Check(Refused(()=>session.EndPausedReader(reviewed))&&ending.EndRequests==0,
            "Stale review cannot end a newer app with identical display fields");
        var exact=session.Response;
        Check(Refused(()=>session.EndPausedReader(exact))&&ending.EndRequests==1&&
            session.Response.Paused&&filters.Releases==0,"Unconfirmed exit preserves restrictions");
        ending.Confirm=true;
        session.EndPausedReader(exact);
        Check(!session.Response.Held&&ending.EndRequests==2&&ending.Releases==1&&filters.Releases==1&&
            Refused(()=>session.EndPausedReader(exact)),"Confirmed exit clears only the reviewed incident once");
        var exited=new Reader{Running=false};
        filters=new();
        monitor.FixtureHold(exited,filters);
        monitor.CheckCoverage(true);
        Check(!session.Response.Held&&session.Response.Armed&&filters.Releases==1&&exited.Releases==1,"Reader exit clears temporary controls");
        var last=new Reader();
        filters=new(){Available=false};
        monitor.FixtureHold(last,filters);
        monitor.CheckCoverage(true);
        Check(session.Response.Paused&&!session.Response.Filtered&&filters.Releases==1,"Unverified network filters leave pause intact");
        last.Running=null;
        monitor.CheckCoverage(true);
        Check(!session.Response.Armed&&session.Response.Held&&last.Releases==0,"Unknown lifetime is not a confirmed exit");
        session.Dispose();
        session.Dispose();
        Check(last.Releases==1&&!session.Response.Held&&!session.Response.Armed,"Shutdown releases remaining pause exactly once");
        return 0;
    }
}
