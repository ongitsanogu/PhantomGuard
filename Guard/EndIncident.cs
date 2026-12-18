// SPDX-License-Identifier: GPL-3.0-only
using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;

namespace PhantomGuard.Guard;

public sealed partial class GuardSession
{
    public void EndPausedReader(ReaderStatus reviewed)
    {
        lock(gate)
        {
            if(boundary==null)throw new InvalidOperationException("The response session has ended.");
            boundary.EndReviewed(reviewed);
        }
        Changed?.Invoke();
    }
}

internal interface IReviewedExit
{
    bool EndAndConfirm();
}

internal sealed partial class ReaderBoundary
{
    // Only the verified live incident can supply a target. Never accept a UI PID.
    internal void EndReviewed(ReaderStatus reviewed)
    {
        lock(sync)
        {
            if(closed||!ReferenceEquals(status,reviewed)||!status.Paused||
               held is not IReviewedExit target||!held.Alive)
                throw new InvalidOperationException("The paused app changed. Review the current incident again.");
            if(!target.EndAndConfirm()||held.Alive)
                throw new InvalidOperationException("Exit could not be confirmed. Review the current controls again.");
            Clear();
        }
        session.Log(DownloadsOnly?Kind.Download:Kind.Decoy,Level.Info,"Paused app ended",reviewed.App+" exited after confirmation. File quarantine is unchanged.");
    }

    sealed partial class ConfirmedReader : IReviewedExit
    {
        [DllImport("kernelbase.dll",ExactSpelling=true)]
        static extern bool CompareObjectHandles(SafeProcessHandle first,SafeProcessHandle second);
        [DllImport("kernel32.dll",ExactSpelling=true)]
        static extern bool TerminateProcess(SafeProcessHandle app,uint exitCode);

        public bool EndAndConfirm()
        {
            if(!Paused||!EligibleLocation(Identity.Image)||Identity.Pid==Environment.ProcessId)return false;
            // Request termination rights only for the confirmed operation.
            // The retained process handle pins identity even across PID reuse.
            using var stop=OpenProcess(0x1001,false,Identity.Pid);
            return !stop.IsInvalid&&CompareObjectHandles(process,stop)&&
                IsProcessCritical(stop,out bool critical)&&!critical&&Paused&&
                TerminateProcess(stop,1)&&WaitForSingleObject(process,2000)==0;
        }
    }
}
