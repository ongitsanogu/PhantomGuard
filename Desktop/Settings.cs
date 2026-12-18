// SPDX-License-Identifier: GPL-3.0-only
using System.Diagnostics;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using PhantomGuard.Guard;
using static PhantomGuard.Desktop.Ui;

namespace PhantomGuard.Desktop;
internal sealed partial class MainWindow
{
    readonly DispatcherTimer samples=new(DispatcherPriority.Background){Interval=TimeSpan.FromSeconds(3)};
    readonly TextBlock memoryValue=Text("Measuring…",13,Mint,true);
    readonly TextBlock privateValue=Text("Measuring…",13,Mint,true);
    readonly TextBlock cpuValue=Text("Measuring…",13,Mint,true);
    long lastTime;
    TimeSpan lastCpu;
    internal bool Sampling=>samples.IsEnabled;

    void UpdateDiagnosticsState()
    {
        bool show=!closed && IsVisible && WindowState!=WindowState.Minimized &&
            current==PageKind.Settings && P.Advanced && overlay.Visibility!=Visibility.Visible;
        if(show==samples.IsEnabled)return;
        if(!show)
        {
            samples.Stop();
            samples.Tick-=SampleProcess;
            return;
        }
        lastTime=0;
        SampleProcess(null,EventArgs.Empty);
        samples.Tick+=SampleProcess;
        samples.Start();
    }

    void SampleProcess(object? sender,EventArgs args)
    {
        using var self=Process.GetCurrentProcess();
        long now=Stopwatch.GetTimestamp();
        var cpu=self.TotalProcessorTime;
        memoryValue.Text=$"{self.WorkingSet64/1048576d:N1} MiB";
        privateValue.Text=$"{self.PrivateMemorySize64/1048576d:N1} MiB";
        double seconds=Stopwatch.GetElapsedTime(lastTime,now).TotalSeconds;
        cpuValue.Text=lastTime==0 || seconds<=0?"Measuring…":
            $"{Math.Clamp(100*(cpu-lastCpu).TotalSeconds/seconds/Environment.ProcessorCount,0,100):N2}%";
        lastTime=now;
        lastCpu=cpu;
    }

    static FrameworkElement Metric(string title,TextBlock value)
    {
        if(value.Parent is Panel old)old.Children.Remove(value);
        var row=Pair(Text(title,13,Dim),value);
        row.Height=39;
        return row;
    }

    void PrivacyInfo()=>Modal("What stays on this PC?",
        "PhantomGuard runs on this computer. It does not send files, event history or usage data to us. Other apps can still use the internet.",
        Stack(
            Setting("history","Local history","This account stores activity, settings and marker records. Optional checks use recent file and sign-in fingerprints. Other software running as you may be able to read them.",new Border()),
            Setting("net","Connections","Review uses the Windows TCP table. It sends no probes and saves no remote addresses.",new Border(),Blue),
            Setting("shield","Windows antivirus","Scans pass content to Windows. Your antivirus can use its own cloud and sample submission settings.",new Border(),Amber),
            Text("Update checks contact GitHub, which receives your IP address. No files, history or telemetry are uploaded. Turn off daily checks in Settings.",13,Dim,false,true).Space(t:8)));

    string ReaderStatus()=>!P.Audit?"Off. Requires existing Windows file audit events.":
        !P.Active?"Monitoring paused.":!session.AuditEvents?"Unavailable. No Windows policy was changed.":
        P.Mode==Preset.Observe?"Observe records events without automatic reader scans.":
        P.CheckReaders?"Listening. Eligible reader scans enabled.":"Listening. Reader scans are off.";

    void ReaderOptions(Preference draft)
    {
        var body=Stack(
            Setting("eye","Use Windows audit events","Requires existing read auditing and permission to view Security events. PhantomGuard never changes auditing policy.",
                Switch(draft.Audit,"Use Windows audit events",on=>ReaderOptions(draft with {Audit=on,CheckReaders=on&&draft.CheckReaders}))),
            Rule());
        if(draft.Audit)
        {
            body.Children.Add(Setting("scan","Automatic reader checks","Check the on-disk executable with Windows antivirus. Only EXEs in Downloads up to 16 MiB qualify. Observe skips this scan.",
                Switch(draft.CheckReaders,"Automatic reader checks",on=>ReaderOptions(draft with {CheckReaders=on}))));
            body.Children.Add(Text("Your antivirus can send samples to its cloud under its own settings.",13,Amber,false,true).Space(b:12));
        }
        body.Children.Add(Card(TitlePair("Review and alerts","Windows may omit reads. PhantomGuard cannot infer a transfer, suspend an app or block its network access from these signals."),14,Dark));
        Modal("Reader review",$"Watch for one identified app reading at least {draft.Threshold} files across two groups in {draft.GroupSeconds} seconds. An open TCP connection outside this PC raises the alert level. Local network connections count too.",
            body,"Save choices",()=>Save(draft),"Cancel");
    }

    void AlertOptions(Preference draft)
    {
        FrameworkElement Pick(string label,int selected,int[] values,Action<int> change,string unit="s")
        {
            var buttons=Row();
            foreach(int n in values)
            {
                var button=ActionButton(n+unit,()=>change(n),primary:selected==n);
                button.Padding=new Thickness(10,8,10,8);
                buttons.Children.Add(button.Space(l:6));
            }
            return Pair(Text(label,14,White,true,true),buttons).Space(t:7,b:7);
        }
        var body=Stack(
            Pick("Different files",draft.Threshold,[2,3,5],n=>AlertOptions(draft with {Threshold=n}),""),
            Pick("Group accesses within",draft.GroupSeconds,[15,30,60],n=>AlertOptions(draft with {GroupSeconds=n})),
            Pick("Repeat delay",draft.Cooldown,[10,20,60],n=>AlertOptions(draft with {Cooldown=n})),
            Pick("Check sign-in apps every",draft.LoginSeconds,[15,45,120],n=>AlertOptions(draft with {LoginSeconds=n})),
            Rule().Space(t:9),
            Setting("bell","Warnings only","Mute routine desktop alerts. Keep history and warnings.",Switch(draft.WarningsOnly,"Warnings only",
                on=>AlertOptions(draft with {WarningsOnly=on}))),
            Text("The delay limits repeated marker entries and routine notifications. Observe silences all desktop alerts.",13,Dim,false,true),
            ActionButton("Use default rules",()=>AlertOptions(draft with {Threshold=2,GroupSeconds=30,Cooldown=20,LoginSeconds=45,WarningsOnly=false}),bare:true,color:Lavender).Space(t:8));
        if(draft.Threshold>draft.Decoys.Length)
            body.Children.Add(Text("Select more markers or lower the file count to receive grouped alerts.",13,Amber,false,true));
        Modal("Alert rules","Balanced groups accesses to different files. Strict also alerts on a single access. A backup or antivirus scan may trigger either.",body,
            "Apply rules",()=>Save(draft),"Cancel");
    }

    void SetStartup(bool on,StartupInfo info)
    {
        var next=P with {StartWithWindows=on,StartupChosen=true};
        if(on&&info.State==StartupState.OtherCopy)
        {
            Modal("Start this copy instead?","The sign-in shortcut currently opens a different copy of PhantomGuard. Switch it to the version you’re using now?",
                Stack(TitlePair("Current shortcut",info.Target!),Rule().Space(t:14,b:14),
                    TitlePair("New shortcut",Environment.ProcessPath!)),
                "Use this copy",()=>Save(next,updateStartup:true,switchFrom:info.Target),"Cancel");
            return;
        }
        Save(next,updateStartup:true);
    }

    FrameworkElement StartupCard()
    {
        var info=session.Startup;
        bool ready=info.State==StartupState.Registered;
        bool missing=info.State==StartupState.Missing&&P.WantsStartup;
        bool unavailable=info.State is StartupState.Conflict or StartupState.Unavailable;
        var (label,tone,message)=info.State switch
        {
            StartupState.Registered=>("Shortcut ready",Mint,P.Configured&&!P.Monitoring?
                P.ResumeAt is {} until?"Open at sign-in. Monitoring resumes at "+until.LocalDateTime.ToString("g")+".":
                "Open at sign-in. Monitoring stays paused until you resume it.":
                "Launch at sign-in for this account. If it doesn’t start, check Startup apps in Windows Settings."),
            StartupState.OtherCopy=>("Other copy",Amber,"Another copy starts at sign-in. Turn this on to switch to the current copy."),
            StartupState.Conflict=>("Check shortcut",Amber,"Another shortcut uses the same name. It has been left alone."),
            StartupState.Unavailable=>("Unavailable",Amber,"Windows couldn’t verify the Startup folder for this account."),
            _ when missing=>("Shortcut missing",Amber,"Your saved preference is on, but the shortcut is missing."),
            _=>("Off",Quiet,"Open PhantomGuard automatically when you sign in to this Windows account.")
        };
        var toggle=Switch(ready||missing,"Start with Windows",on=>SetStartup(on,info));
        toggle.IsEnabled=!unavailable;
        var actions=Row();
        if(missing)actions.Children.Add(ActionButton("Repair",()=>SetStartup(true,info),"refresh").Space(r:8));
        actions.Children.Add(toggle);
        var start=Stack(Pair(Text("Startup",17,White,true),Badge(label,tone)),
            Setting("power","Start with Windows",message,actions).Space(t:13,b:11));
        if(ready||missing)
        {
            start.Children.Add(Rule());
            var tray=Switch(P.CanStartInTray,"Start in tray",on=>Save(P with {StartInTray=on}));
            tray.IsEnabled=P.Configured&&P.Tray;
            string detail=!P.Configured?"The dashboard opens until you finish setup.":
                !P.Tray?"Enable Close to system tray below to start quietly.":
                P.StartInTray?"Start quietly with just the tray icon.":"Show the dashboard when you sign in.";
            start.Children.Add(Setting("moon","Start in tray",detail,tray).Space(t:12,b:1));
        }
        return Card(start,20,PanelColor,Line);
    }

    FrameworkElement SettingsPage()
    {
        var layout=Stack();
        layout.Children.Add(UpdateCard().Space(b:15));
        layout.Children.Add(StartupCard().Space(b:15));
        var prefs=Stack(Text("Desktop",17,White,true).Space(b:6));
        if(!P.Configured)
            prefs.Children.Add(Setting("shield","Monitoring is off","Finish setup to enable monitoring and tray controls.",ActionButton("Set up",()=>Setup(P),primary:true)));
        else
        {
            prefs.Children.Add(Setting("moon","Close to system tray","When off, closing the window stops all checks.",
                Switch(P.Tray,"Close to system tray",on=>Save(P with {Tray=on}))));
            prefs.Children.Add(Rule());
            prefs.Children.Add(Setting("bell","Desktop alerts","Requires the tray. Observe records without notifications.",
                Switch(P.Alerts,"Desktop alerts",on=>Save(P with {Alerts=on}))));
            prefs.Children.Add(Rule());
            prefs.Children.Add(Setting("screen","Gaming mode","Quiet review alerts during fullscreen use. Urgent warnings can still appear.",
                Switch(P.Gaming,"Gaming mode",on=>Save(P with {Gaming=on}))));
        }
        prefs.Children.Add(Rule());
        prefs.Children.Add(Setting("spark","Motion","Animate Wisp, the dials and transitions while visible. This applies only to PhantomGuard.",
            Switch(P.Motion,"Motion",on=>Save(P with {Motion=on}))));
        prefs.Children.Add(Rule());
        prefs.Children.Add(Setting("settings","Advanced view","Show event sources, live CPU and memory use, and local storage details.",
            Switch(P.Advanced,"Advanced view",on=>Save(P with {Advanced=on}))));
        layout.Children.Add(Card(prefs));
        if(P.Configured)
        {
            var monitor=Stack(Text("Protection controls",17,White,true).Space(b:5),
                Setting("folder","Downloads",P.Downloads?(P.CanQuarantine?"Automatic quarantine requested":"Checks enabled"):"Off",
                    ActionButton("Download options",()=>DownloadOptions(P))),
                Rule(),
                Setting("target","Decoy library",$"{P.Decoys.Length} of {Templates.All.Count} selected   /   {PlaceLabel(P.Place)}",ActionButton("Choose files",()=>EditDecoys(P))),
                Rule(),Setting("shield","Preset",P.Mode+"   /   "+Explain(P.Mode),ActionButton("Choose preset",()=>ChoosePreset(P))),
                Rule(),Setting("bell","Alert rules",$"{P.Threshold} files in {P.GroupSeconds} seconds. Sign-in interval {P.LoginSeconds} seconds.",ActionButton("Edit rules",()=>AlertOptions(P))),
                Rule(),Setting("radar","Reader review",ReaderStatus(),ActionButton("Configure",()=>ReaderOptions(P))));
            layout.Children.Add(Card(monitor).Space(t:15));
        }
        if(P.Advanced)
        {
            var advanced=Stack(
                Pair(Text("Local diagnostics",17,White,true),Text("Every 3 seconds",12,Dim)),
                Metric("PhantomGuard CPU use",cpuValue),
                Metric("App working set",memoryValue),
                Metric("Private committed memory",privateValue),
                Rule().Space(t:5,b:5),
                StatusRow("Defender event channel",session.DefenderEvents?"Listening":"Inactive",Dim),
                StatusRow("Security audit channel",session.AuditEvents?"Listening":"Inactive",Dim),
                Text("Profile folder",13,White,true).Space(t:8),
                Text(session.Root,13,Dim,false,true).Space(t:5),
                Text("Quitting stops all monitors. This build has no privileged service.",13,Dim,false,true).Space(t:6));
            layout.Children.Add(Card(advanced).Space(t:15));
        }
        var days=Row();
        foreach(var n in new[]{7,30,90})
            days.Children.Add(ActionButton(n+"d",()=>ChooseDays(n),primary:n==P.Days).Space(l:5));
        var privacy=Stack(Text("Privacy & history",17,White,true).Space(b:5),
            Setting("lock","On this PC","Local storage and the separate antivirus cloud settings.",ActionButton("How it works",PrivacyInfo)),
            Rule(),Setting("eye","Minimal history","Hide details on new decoy, sign-in, Defender, scan and download records. Older entries and alert titles stay unchanged.",
                Switch(P.MinimalHistory,"Minimal history",on=>Save(P with {MinimalHistory=on}))),
            Rule(),
            Setting("history","Keep activity for","Up to 4,000 events. Quarantined files are separate.",days),
            Rule(),Setting("export","Diagnostic report","Review redacted counts and settings before saving. Nothing is sent.",ActionButton("Preview",Diagnostic)),
            Rule(),Setting("close","Clear local history",session.Events.Temporary?"Only this session’s temporary history is available.":
                "Remove activity and catch-up fingerprints. Recent files can be checked again.",ActionButton("Clear",ClearHistory,color:Rose)));
        layout.Children.Add(Card(privacy).Space(t:15));
        var manage=Stack(Text("Manage PhantomGuard",17,White,true).Space(b:6),
            Setting("box","Desktop preview","Downloads and installation require your approval.",ActionButton("About",About)),
            Rule(),Setting("refresh","Reset monitoring","Stop startup, remove unchanged decoys and return to setup.",ActionButton("Reset",Reset,color:Rose)),
            Rule(),Setting("power","Quit PhantomGuard","Stops monitoring and closes the tray app.",ActionButton("Quit",quit)));
        layout.Children.Add(Card(manage).Space(t:15));
        return layout;
    }

    void ChooseDays(int days)
    {
        var next=P with {Days=days};
        if(days==P.Days)return;
        if(days>P.Days){Save(next);return;}
        Modal("Shorten history?","Entries older than "+days+" days will be removed now. This can’t be undone.",null,"Apply",()=>Save(next),"Cancel",true);
    }
    void Diagnostic()
    {
        string data=session.Diagnostics();
        Modal("Diagnostic preview","Only the text below will be written to your selected file.",Card(Text(data,13,Dim,false,true),13,Dark),"Save report",()=>{
            var picker=new Microsoft.Win32.SaveFileDialog{FileName="PhantomGuard-report.txt",Filter="Text file (*.txt)|*.txt",OverwritePrompt=true,AddExtension=true};
            if(picker.ShowDialog(this)!=true)return;
            try
            {
                if(File.Exists(picker.FileName))throw new IOException("Please use a new filename.");
                using var output=new FileStream(picker.FileName,FileMode.CreateNew,FileAccess.Write);
                output.Write(Encoding.UTF8.GetBytes(data));
                Dismiss();Toast("Diagnostic report saved");
            }
            catch(Exception ex){Fail(ex);}
        });
    }
    void ClearHistory()=>Modal("Clear all activity?",session.Events.Temporary?"Clear only this session’s temporary activity and catch-up history. Older history is unavailable.":
        "Removes the timeline, sign-in comparison and catch-up fingerprints. Recent downloads may be checked again. Settings and quarantine are unchanged.",null,
        "Clear history",()=>{try{session.ClearHistory();RefreshBell();Dismiss();Toast("History cleared");}catch(Exception ex){Fail(ex);}},"Cancel",true);
    void Reset()=>Modal("Reset monitoring?","This turns off the startup entry, stops checks and removes only verified, unchanged decoys. Activity and quarantined downloads stay on this PC.",
        null,"Reset monitoring",()=>{
            (int Removed,int Preserved) results=default;
            Work("Checking marker ownership",()=>Task.Run(()=>results=session.Reset()),()=>{
                trayChanged();Navigate(PageKind.Overview);Toast($"Removed {results.Removed} decoys. Preserved {results.Preserved} unverified files.");
            });
        },"Cancel",true);
}
