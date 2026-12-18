// SPDX-License-Identifier: GPL-3.0-only
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Windows;
using System.Windows.Threading;
using PhantomGuard.Guard;

namespace PhantomGuard.Desktop;

internal static class Entry
{
    [STAThread]
    public static int Main(string[] args)
    {
        if(args is ["--finish-portable",var pid,var started])return UpdateInstall.Finish(pid,started);
        if(args.Length==2&&args[0]=="--read-test")
        {
            try {return Probe.ReadProbe(GuardPaths.Profile,args[1])?0:1;}
            catch {return 1;}
        }
        try
        {
            var id=WindowsIdentity.GetCurrent().User?.Value??"local";
            using var mutex=new Mutex(true,@"Local\PhantomGuard.Desktop."+id,out bool first);
            using var activate=new EventWaitHandle(false,EventResetMode.AutoReset,@"Local\PhantomGuard.Show."+id);
            if(!first){activate.Set();return 0;}
            using var session=new GuardSession();
            var app=new GuardApp(session);
            var handler=ThreadPool.RegisterWaitForSingleObject(activate,(_,_)=>app.Dispatcher.BeginInvoke(app.Open),null,Timeout.Infinite,false);
            try
            {
                app.Initialize(args is ["--tray"]);
                return app.Run();
            }
            finally
            {
                handler.Unregister(null);
                mutex.ReleaseMutex();
            }
        }
        catch(Exception ex)
        {
            MessageBox.Show("PhantomGuard could not start. No protection is assumed. Check the local app folder and the permissions for this profile.\n\n"+ex.Message,
                "PhantomGuard",MessageBoxButton.OK,MessageBoxImage.Warning);
            return 1;
        }
    }
}

internal sealed partial class GuardApp : Application
{
    readonly GuardSession session;
    MainWindow? dashboard;
    TrayIcon? tray;
    internal bool TrayReady=>tray!=null;
    readonly DispatcherTimer release=new(DispatcherPriority.ApplicationIdle){Interval=TimeSpan.FromMilliseconds(550)};
    readonly DispatcherTimer quietCheck=new(DispatcherPriority.Background){Interval=TimeSpan.FromSeconds(15)};
    bool exiting;
    bool quiet;
    DateTime lastPopup;
    DateTime lastWarning;
    public GuardApp(GuardSession session)
    {
        this.session=session;
        ShutdownMode=ShutdownMode.OnExplicitShutdown;
        System.Windows.Media.RenderOptions.ProcessRenderMode=System.Windows.Interop.RenderMode.SoftwareOnly;
        quietCheck.Tick+=(_,_)=>EndQuietPeriod();
        release.Tick+=(_,_)=>{
            release.Stop();
            if(exiting||dashboard!=null)return;
            // The closed dashboard is the largest short-lived object graph.
            // Release it once on return to tray, never on a repeating timer.
            Resources.MergedDictionaries.Clear();
            GC.Collect(GC.MaxGeneration,GCCollectionMode.Aggressive,blocking:true,compacting:true);
        };
    }

    internal void PrepareDashboard()
    {
        if(Resources.MergedDictionaries.Count!=0)return;
        Resources.MergedDictionaries.Add(new ResourceDictionary{Source=new Uri("/PhantomGuard;component/Theme.xaml",UriKind.Relative)});
        Resources.MergedDictionaries.Add(new ResourceDictionary{Source=new Uri("/PhantomGuard;component/Mark.xaml",UriKind.Relative)});
    }

    public void Initialize(bool background)
    {
        session.Recorded+=Record;
        session.Changed+=HealthChanged;
        session.Begin();
        if(session.Root.Equals(GuardPaths.Profile,StringComparison.OrdinalIgnoreCase))BeginUpdates();
        bool interrupted=ReaderRecovery.For(session).Pending;
        if(interrupted)session.Log(Kind.System,Level.Warning,"Review previous reader session",ReaderRecovery.Warning);
        RefreshTray();
        if(interrupted||!background||tray==null||!session.Settings.CanStartInTray)Open();
    }

    internal MainWindow Dashboard()
    {
        release.Stop();
        if(dashboard!=null)return dashboard;
        PrepareDashboard();
        dashboard=new MainWindow(session,RefreshTray,Quit);
        MainWindow=dashboard;
        dashboard.Closing+=(sender,e)=>{
            if(!exiting&&tray==null&&!e.Cancel&&!TryEndResponse(()=>dashboard!))e.Cancel=true;
        };
        dashboard.Closed+=(_,_)=>{
            dashboard=null;
            MainWindow=null;
            if(!exiting&&tray==null)Quit();
            else if(!exiting)release.Start();
        };
        return dashboard;
    }

    public void Open()
    {
        if(exiting)return;
        var view=Dashboard();
        if(!view.IsVisible)view.Show();
        if(view.WindowState==WindowState.Minimized)view.WindowState=WindowState.Normal;
        if(view.ShowActivated)view.Activate();
        view.PresentHold();
        quiet=false;quietCheck.Stop();
    }

    void Record(Guard.Entry item)
    {
        Dispatcher.BeginInvoke(DispatcherPriority.Background,new Action(()=>{
            if(exiting)return;
            dashboard?.Receive(item);
            if(tray==null||item.Level==Level.Info||!session.Settings.Alerts||session.Settings.Mode==Preset.Observe||
                item.Kind==Kind.Scan&&item.Level!=Level.Warning)return;
            if(item.Level!=Level.Warning)
            {
                if(session.Settings.WarningsOnly)return;
                if(session.Settings.Gaming&&Fullscreen()){quiet=true;quietCheck.Start();return;}
                if(DateTime.UtcNow-lastPopup<TimeSpan.FromSeconds(session.Settings.Cooldown))return;
            }
            else
            {
                if(DateTime.UtcNow-lastWarning<TimeSpan.FromSeconds(4))return;
                lastWarning=DateTime.UtcNow;
            }
            lastPopup=DateTime.UtcNow;
            if(!session.Response.Held)tray.Notify(item.Title+" • Open Activity for details.",item.Level==Level.Warning);
        }));
    }
    int refreshQueued;
    ReaderStatus? announced;
    void HealthChanged()
    {
        if(Interlocked.Exchange(ref refreshQueued,1)!=0)return;
        Dispatcher.BeginInvoke(DispatcherPriority.Background,new Action(()=>{
            Volatile.Write(ref refreshQueued,0);
            if(exiting)return;
            dashboard?.StatusChanged();
            if(tray!=null)RefreshTray();
            // Guard owns the decision. A verified hold may arrive without a
            // decoy event, so neither the journal nor an alert title is a gate.
            var state=session.Response;
            dashboard?.PresentHold();
            if(!state.Held){announced=null;return;}
            if(ReferenceEquals(announced,state))return;
            announced=state;
            if(tray!=null&&session.Settings.Alerts)
                tray.Notify("Review app restrictions. Open PhantomGuard to check pause and network status.",true);
        }));
    }

    void EndQuietPeriod()
    {
        if(!quiet||Fullscreen())return;
        quiet=false;quietCheck.Stop();
        if(!exiting&&session.Settings.Alerts&&!session.Settings.WarningsOnly&&session.Settings.Mode!=Preset.Observe)
            tray?.Notify("Activity was recorded during fullscreen use. Open Activity to review.",false);
    }

    void OpenFor(Action<MainWindow> action)
    {
        Open();
        if(dashboard is {CanNavigate:true} view)action(view);
    }

    void RefreshTray()
    {
        if(!session.Settings.Configured||!session.Settings.Tray)
        {
            DisposeTray();return;
        }
        try
        {
            tray??=new TrayIcon(Open,()=>OpenFor(view=>{
                if(session.Response is {Held:true} incident)view.ReviewIncident(incident);
                else view.OpenAlerts();
            }),Quit,EndQuietPeriod,TrayLost,
                ()=>OpenFor(view=>view.ScanFile()),()=>OpenFor(view=>view.Navigate(PageKind.Quarantine)));
            var label=TrayLabel(session);
            if(!tray.Update(label))TrayLost();
        }
        catch(Exception ex) when(ex is InvalidOperationException or System.ComponentModel.Win32Exception){TrayLost();}
    }

    internal static string TrayLabel(GuardSession session)
    {
        var response=session.Response;
        if(response.Held)return session.DownloadResponse?"PhantomGuard · Review running download":"PhantomGuard · Review reader in Protection";
        if(ReaderRecovery.For(session).Pending)return "PhantomGuard · Review previous reader session";
        if(!response.Armed&&response!=Desktop.MainWindow.Off)return "PhantomGuard · Reader response interrupted";
        var p=session.Settings;
        if(!p.Active)return "PhantomGuard · Paused"+(p.ResumeAt is {} until?" until "+until.LocalDateTime.ToString("t"):"");
        if(session.Issue!=null||session.StorageFault||p.Downloads&&(!session.DownloadEvents||session.StandardDownloads==false)||session.Antivirus.RealTime==false||
            session.LastCheck?.Passed==false)return "PhantomGuard · Check protection";
        return "PhantomGuard · "+p.Mode;
    }

    void TrayLost()
    {
        DisposeTray();
        if(exiting)return;
        session.Log(Kind.System,Level.Warning,"Tray unavailable","Keep the window open. Closing it will stop monitoring.");
        Open();
    }

    [StructLayout(LayoutKind.Sequential)] struct Bounds {public int Left,Top,Right,Bottom;}
    [StructLayout(LayoutKind.Sequential)] struct Monitor {public int Size;public Bounds Area,Work;public uint Flags;}
    [DllImport("user32.dll")] static extern nint GetForegroundWindow();
    [DllImport("user32.dll")] static extern bool GetWindowRect(nint handle,out Bounds rect);
    [DllImport("user32.dll")] static extern nint MonitorFromWindow(nint window,uint flags);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern bool GetMonitorInfo(nint monitor,ref Monitor data);
    static bool Fullscreen()
    {
        nint window=GetForegroundWindow();
        if(window==0||!GetWindowRect(window,out var rect))return false;
        var monitor=new Monitor{Size=Marshal.SizeOf<Monitor>()};
        if(!GetMonitorInfo(MonitorFromWindow(window,2),ref monitor))return false;
        var screen=monitor.Area;
        return rect.Left<=screen.Left&&rect.Top<=screen.Top&&rect.Right>=screen.Right&&rect.Bottom>=screen.Bottom;
    }
    void DisposeTray()
    {
        quietCheck.Stop();quiet=false;
        tray?.Dispose();tray=null;
    }
    internal bool TryEndResponse(Func<MainWindow> reviewWindow)
    {
        // Stop checks for a hold under the same lock used to acquire one.
        // Never dispose the session on the strength of a UI snapshot.
        try{ReaderRecovery.For(session).Stop(session);return true;}
        catch(Exception ex)
        {
            if(session.Response is {Held:true} incident)reviewWindow().ReviewIncident(incident,true);
            else MessageBox.Show("Could not stop reader response. "+ex.Message,"Quit cancelled",MessageBoxButton.OK,MessageBoxImage.Warning);
            return false;
        }
    }
    void Quit()
    {
        if(exiting)return;
        if(dashboard?.Busy==true){Open();return;}
        if(!TryEndResponse(()=>{Open();return Dashboard();}))return;
        exiting=true;
        DisposeTray();
        Shutdown();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        exiting=true;
        EndUpdates();
        release.Stop();
        session.Recorded-=Record;
        session.Changed-=HealthChanged;
        DisposeTray();
        base.OnExit(e);
    }
}
