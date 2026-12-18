// SPDX-License-Identifier: GPL-3.0-only
namespace PhantomGuard.Guard;

// Large transient scan and encryption buffers can otherwise remain committed
// for the lifetime of a quiet tray process. Only schedule after a sizeable
// burst and skip the work if the runtime already did a full collection.
internal static class ScanMemory
{
    const long Threshold=12L*1024*1024;
    static readonly object gate=new();
    static Timer? cleanup;
    static long completed,earliest;
    static int collection;
    internal static void Released(long size)
    {
        if(size<85000)return;
        lock(gate)
        {
            int generation=GC.CollectionCount(GC.MaxGeneration);
            if(collection!=generation){completed=0;collection=generation;}
            completed+=size;
            if(completed<Threshold)return;
            cleanup??=new Timer(Trim,null,Timeout.Infinite,Timeout.Infinite);
            cleanup.Change(Math.Max(6500,earliest-Environment.TickCount64),Timeout.Infinite);
        }
    }

    static void Trim(object? state)
    {
        lock(gate)
        {
            if(completed<Threshold||collection!=GC.CollectionCount(GC.MaxGeneration))return;
            completed=0;
            earliest=Environment.TickCount64+60000;
        }
        GC.Collect(GC.MaxGeneration,GCCollectionMode.Aggressive,blocking:true,compacting:true);
    }
}
