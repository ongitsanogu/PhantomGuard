// SPDX-License-Identifier: GPL-3.0-only
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Threading;
using PhantomGuard.Desktop;
using PhantomGuard.Guard;

internal static class WindowCycle
{
    static void Wait(int milliseconds)
    {
        var frame=new DispatcherFrame();
        var timer=new DispatcherTimer{Interval=TimeSpan.FromMilliseconds(milliseconds)};
        timer.Tick+=(_,_)=>{timer.Stop();frame.Continue=false;};
        timer.Start();
        Dispatcher.PushFrame(frame);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static WeakReference OpenAndClose(GuardApp app,int pass)
    {
        var view=app.Dashboard();
        var weak=new WeakReference(view);
        view.WindowStartupLocation=WindowStartupLocation.Manual;
        view.ShowInTaskbar=false;
        view.Left=-20000;
        view.Top=-20000;
        view.ShowActivated=false;
        app.Open();
        Wait(700);
        Report("Overview "+pass);
        view.Navigate(PageKind.Settings);
        Wait(pass==1?3400:320);
        if(!view.Sampling)throw new Exception("No live diagnostics.");
        view.WindowState=WindowState.Minimized;
        Wait(120);
        if(view.Sampling)throw new Exception("Sampling while minimized.");
        view.WindowState=WindowState.Normal;
        Wait(140);
        if(!view.Sampling)throw new Exception("Sampling did not resume.");
        view.Navigate(PageKind.Overview);
        Wait(300);
        if(view.Sampling)throw new Exception("Sampling outside diagnostics.");
        view.Close();
        if(view.IsVisible||app.MainWindow!=null||!app.TrayReady)throw new Exception("Failed to return to tray.");
        return weak;
    }

    static void Report(string label)
    {
        using var self=Process.GetCurrentProcess();
        Console.WriteLine($"{label}   WS {self.WorkingSet64/1048576d:N1} MiB   Private {self.PrivateMemorySize64/1048576d:N1} MiB");
    }

    internal static int Run(GuardSession session,GuardApp app)
    {
        session.Configure(new Preference{Configured=true,Advanced=true,StartWithWindows=false,Alerts=false,Decoys=Templates.Full()});
        app.Initialize(true);
        try
        {
            Wait(400);
            if(!app.TrayReady)throw new Exception("Failed to register the tray icon.");
            Report("Initial tray");
            var weak=new List<WeakReference>();
            for(int i=1;i<=4;i++)
            {
                weak.Add(OpenAndClose(app,i));
                Wait(950);
                Report("Closed "+i);
                if(session.Markers.States.Count(s=>s.Armed)!=Templates.All.Count)throw new Exception("Marker coverage changed.");
            }
            // A final collection checks for references surviving a closed window.
            for(int cycle=0;cycle<3;cycle++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
                Wait(250);
            }
            if(weak.Any(w=>w.IsAlive))throw new Exception("Closed window still held after collection.");
            Report("Settled tray");
            Console.WriteLine("PASS: four tray transitions, dashboard collection, diagnostics pause and resume");
            return 0;
        }
        finally
        {
            session.Reset();
            app.Shutdown();
        }
    }
}
