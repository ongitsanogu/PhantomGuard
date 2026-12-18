using System.Diagnostics;
using System.IO;
using System.Windows.Threading;
using PhantomGuard.Desktop;
using PhantomGuard.Guard;

internal static class IdleBench
{
    // One session of the real tray loop, using synthetic markers in the build
    // folder. The fixture never registers for startup or subscribes to system logs.
    internal static int Run(GuardSession session,GuardApp app,bool afterOpen)
    {
        session.Configure(new Preference {StartupChosen=true,StartWithWindows=false,Tray=true,Advanced=afterOpen,
            Alerts=false,DefenderWatch=false,StartupWatch=false}.WithAutomation());
        app.Initialize(true);
        if(!app.TrayReady)throw new Exception("Tray icon unavailable.");
        session.Maintain(DateTimeOffset.UtcNow).GetAwaiter().GetResult();
        if(!session.DownloadEvents||session.LastCheck?.Passed!=true||session.LastCheck.Held!=true)
            throw new Exception("Automatic protection did not initialize in the fixture.");
        using var upkeep=new System.Threading.Timer(_=>{var tick=session.Maintain(DateTimeOffset.UtcNow);},null,15000,15000);
        if(afterOpen)WindowCycle.OpenAndClose(app,1);
        var timer=new DispatcherTimer {Interval=TimeSpan.FromSeconds(10)};
        using var process=Process.GetCurrentProcess();
        var times=new List<(double ram,double committed,double cpu)>();
        var sw=Stopwatch.StartNew();
        double startCPU=0,startSeconds=0;
        var path=Path.Combine(AppContext.BaseDirectory,afterOpen?"tray-after-open.txt":"tray-measurements.txt");
        File.WriteAllText(path,$"Tray with {Templates.All.Count} synthetic markers, a private Downloads monitor, catch-up, maintenance and a completed self-test. No Windows event subscriptions in this fixture.\n");
        timer.Tick+=(_,_)=>{
            process.Refresh();
            if(session.Markers.States.Count(s=>s.Armed)!=Templates.All.Count)throw new Exception("Marker coverage changed.");
            if(!session.DownloadEvents||session.Issue!=null||session.LastMaintenance is not {} last||
                DateTimeOffset.UtcNow-last>TimeSpan.FromSeconds(45))throw new Exception("Background protection was interrupted.");
            double cpu=process.TotalProcessorTime.TotalSeconds,seconds=sw.Elapsed.TotalSeconds;
            if(times.Count==0){startCPU=cpu;startSeconds=seconds;}
            times.Add((process.WorkingSet64/1048576d,process.PrivateMemorySize64/1048576d,cpu));
            File.AppendAllText(path,$"{seconds:F1}s / {times[^1].ram:F1} MiB WS / {times[^1].committed:F1} MiB private / {cpu:F3}s CPU\n");
            if(seconds-startSeconds>=600)
            {
                timer.Stop();
                string result=$"{seconds-startSeconds:F1} seconds. Average WS {times.Average(t=>t.ram):F1} MiB, peak WS {times.Max(t=>t.ram):F1} MiB, average private {times.Average(t=>t.committed):F1} MiB, average total CPU {100*(cpu-startCPU)/(seconds-startSeconds)/Environment.ProcessorCount:F3}%";
                File.AppendAllText(path,result);
                Console.WriteLine(result);
                session.Reset();
                app.Shutdown();
            }
        };
        timer.Start();
        return app.Run();
    }
}
