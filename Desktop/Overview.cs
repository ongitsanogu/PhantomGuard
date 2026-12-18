// SPDX-License-Identifier: GPL-3.0-only
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using PhantomGuard.Guard;
using static PhantomGuard.Desktop.Ui;
using LogItem=PhantomGuard.Guard.Entry;

namespace PhantomGuard.Desktop;

internal sealed partial class MainWindow
{
    readonly ContentControl latest=new(){HorizontalContentAlignment=HorizontalAlignment.Stretch};
    readonly ContentControl summary=new(){HorizontalContentAlignment=HorizontalAlignment.Stretch};
    Border? attention;
    TextBlock? greeting,subheading,heroState;
    static readonly WispDialogue dialogue=new();

    static (string Icon,string Tone) Symbol(LogItem row)
    {
        if(row.Level==Level.Warning)return ("warn",Rose);
        if(row.Level==Level.Review)return ("eye",Amber);
        return row.Kind switch {
            Kind.Decoy=>("target",Blue),Kind.Vault=>("box",Lavender),
            Kind.Scan=>("scan",Mint),Kind.Test=>("pulse",Mint),
            Kind.SignIn=>("power",Blue),Kind.Defender=>("shield",Blue),_=>("shield",Lavender)
        };
    }

    static string When(LogItem entry)=>entry.When.LocalDateTime.Date==DateTime.Today?
        entry.When.LocalDateTime.ToString("HH:mm"):entry.When.LocalDateTime.ToString("MMM d");

    internal static string? DefenderNotice(Health status)
    {
        if(status.Checked==default)return null;
        if(status.RealTime==true)return status.Outdated?"Defender definitions look out of date. Review Windows Security for updates.":null;
        return status.RealTime==false
            ?"Defender reported real-time protection off. Check your antivirus in Windows Security."
            :"Wisp couldn’t confirm Defender’s status. Review your antivirus in Windows Security.";
    }

    void RefreshOverview()
    {
        if(current!=PageKind.Overview||closed||greeting==null||subheading==null||heroState==null)return;
        var states=session.Markers.States;
        int watching=states.Count(s=>s.Armed);
        bool incomplete=P.Active&&(session.Issue!=null||session.StorageFault||states.Length<P.Decoys.Length||
            states.Any(s=>!s.Armed&&s.Note!="Rearming"&&s.Note!="Verifying change")||
            P.Decoys.Length>0&&!session.Markers.WatchingChanges||P.StartupWatch&&!session.LoginEvents||
            P.DefenderWatch&&!session.DefenderEvents||P.Audit&&!session.AuditEvents||P.Downloads&&(!session.DownloadEvents||session.StandardDownloads==false));
        bool anything=states.Length>0||session.LoginEvents||session.DefenderEvents||session.AuditEvents||session.DownloadEvents;
        ActivitySummary? activity=null;
        List<TimelineItem> logs=[];
        try {activity=session.Events.Summary();logs=session.Events.Read(3,includeRoutine:false);}
        catch(IOException){activity=null;incomplete=P.Active;}
        var progress=session.Downloads;
        (string tag,string title,string body,string tone)=session.RecoveryNeeded
            ? ("SETUP NEEDED","Check settings.","Monitoring is off. Setup will back up unreadable settings first. Quarantined files are still available.",Amber)
            : !P.Configured
            ? ("FIRST LAUNCH","Meet Wisp.","Set up automatic download checks, quarantine and decoy alerts in one step.",Lavender)
            : !P.Active
            ? ("MONITORING PAUSED","Wisp is resting.",P.ResumeAt is {} until?
                "Checks resume automatically at "+until.LocalDateTime.ToString("g")+".":
                "Checks are paused until you resume. Windows settings haven’t changed.",Amber)
            : DefenderNotice(session.Antivirus) is { } notice
            ? ("REVIEW DEFENDER","Check Defender.",notice,Amber)
            : incomplete||!anything
            ? ("CHECK COVERAGE","Wisp needs a hand.",session.Events.Temporary?"Activity is temporary. Check storage and restart to retry.":
                P.Downloads&&session.StandardDownloads==false?"Windows Downloads points elsewhere. Check the watched folder in Downloads.":
                session.StorageFault?"Activity could not be saved. Check free disk space.":
                "Some monitors are unavailable. Review Protection to see what’s running.",Amber)
            : P.Mode==Preset.Observe
            ? ("OBSERVE MODE","Watching quietly.","Activity is recorded. Automatic quarantine and desktop alerts are paused.",Lavender)
            : session.LastCheck is {Passed:false}
            ? ("CHECK PROTECTION","Test needs review.","The last protection test was incomplete. Open Protection to see the results.",Amber)
            : progress.Searching||progress.Waiting>0
            ? ("CHECKING DOWNLOADS","Wisp is scanning.",progress.Searching?"Looking for recent files in Downloads. Keep new programs closed until checked.":
                $"{progress.Waiting} {(progress.Waiting==1?"file":"files")} in the queue. Leave new downloads closed until the checks finish.",Lavender)
            : ("MONITORING  /  "+P.Mode.ToString().ToUpperInvariant(),"Wisp is on watch.",
              !P.Downloads?"Monitoring changes on this PC. Automatic download checks are off.":
              !P.CanQuarantine?"New downloads are checked. Automatic quarantine is off.":
              !P.Tray||!P.Alerts?"Automatic quarantine is on. Desktop alerts are off.":
              "Checking downloads and isolating malware detections and exact matches to your manual holds.",Mint);
        var response=session.Response;
        if(response.Held)
            (tag,title,body,tone)=(session.DownloadResponse?"RUNNING DOWNLOAD":"READER RESPONSE","Review an app.","Check the process pause and network filters before releasing this app.",Amber);
        else if(Recovery.Pending)
            (tag,title,body,tone)=("READER RESPONSE","Review last session.","Reader response is off. Temporary controls may have ended.",Amber);
        else if(!response.Armed&&response!=Off)
            (tag,title,body,tone)=("READER RESPONSE","Check response.",response.Detail,Amber);
        heroState.Text=tag;
        heroState.Foreground=Paint(tone);
        greeting.Text=title;subheading.Text=body;

        if(attention!=null&&response.Held)
        {
            attention.Visibility=Visibility.Visible;
            attention.Child=ResponseCard(response);
        }
        else if(attention!=null&&Recovery.Pending)
        {
            attention.Visibility=Visibility.Visible;
            attention.Child=RecoveryCard();
        }
        else if(attention!=null&&activity==null)
        {
            attention.Visibility=Visibility.Visible;
            attention.Child=Card(Pair(Text("Activity is unavailable. Check disk space.",14,Amber,true,true),
                ActionButton("Retry",RefreshOverview,"refresh")),12);
        }
        else if(attention!=null&&activity!=null)
        {
            attention.Visibility=P.Configured?Visibility.Visible:Visibility.Collapsed;
            string heading=activity.Pending switch {0=>"No alerts waiting",1=>"1 alert to review",_=>$"{activity.Pending} alerts to review"};
            string stats=$"Last 24 hours   /   {activity.Downloads} download {(activity.Downloads==1?"report":"reports")}   /   {activity.Held} quarantined";
            var reviewTone=activity.Urgent>0?Rose:activity.Pending>0?Amber:Lavender;
            var content=Pair(Pair(Token(activity.Pending>0?"bell":"pulse",reviewTone,33).Space(r:12),
                Stack(Text(heading,14,White,true,true),Text(stats,12,Dim,false,true).Space(t:3)).Space(r:6),true),
                ActionButton(activity.Pending>0?"Review alerts":"View activity",activity.Pending>0?OpenAlerts:()=>OpenHistory("All"),"right",bare:true,color:reviewTone));
            attention.Child=Card(content,12,activity.Urgent>0?"#10090B":PanelColor,activity.Urgent>0?"#432629":Line);
        }

        var rows=Stack();
        if(activity==null)rows.Children.Add(Text("Recent activity could not be loaded.",14,Amber,false,true).Space(t:16));
        else if(logs.Count==0)
            rows.Children.Add(Row(Token("pulse",Lavender,36).Space(r:13),
                Stack(Text("No events yet",14,White,true),Text("Run a protection test to add a result.",13,Dim,false,true).Space(t:4))).Space(t:21));
        foreach(var row in logs)
        {
            var item=row.Event;
            var (key,color)=Symbol(item);
            var label=Text(item.Title+(item.Download!=null?"   /   "+item.Download.Name:""),13,White,true);
            label.TextTrimming=TextTrimming.CharacterEllipsis;
            var line=Pair(Pair(Token(key,color,29).Space(r:10),label,true),Text(When(item),12,Dim).Space(l:10));
            var btn=Clickable(line,item.Title,()=>Detail(row),true);
            btn.HorizontalContentAlignment=HorizontalAlignment.Stretch;
            btn.Padding=new Thickness(4,3,4,3);
            rows.Children.Add(btn);
        }
        latest.Content=rows;
        string av=session.Antivirus.Checked==default?"Not checked":session.Antivirus.RealTime switch {true=>"On",false=>"Off",_=>"Unknown"};
        var status=Stack(
            StatusRow("Decoy files",P.Active&&P.Decoys.Length>0?$"{watching} of {P.Decoys.Length} armed":"Off",
                watching>0&&watching==P.Decoys.Length?Mint:watching>0?Amber:Quiet,35),
            StatusRow("Auto quarantine",!P.AutoQuarantine?"Off":!P.CanQuarantine?"Paused":session.DownloadEvents?"On":"Unavailable",
                !P.AutoQuarantine?Quiet:P.CanQuarantine&&session.DownloadEvents?Mint:Amber,35),
            StatusRow("Microsoft Defender",av,session.Antivirus.RealTime==true?Mint:session.Antivirus.RealTime==false?Amber:Quiet,35));
        if(P.Configured&&!response.Held)
        {
            status.Children.Add(StatusRow(session.DownloadResponse?"Running downloads":"Reader response",response.Armed?"Armed":response==Off?"Off":"Interrupted",response.Armed?Mint:Dim,35));
            if(response.Armed)status.Children.Add(Restrictions(response));
        }
        summary.Content=status;
    }

    static Grid StatusRow(string label,string value,string color,int height=39)
    {
        var row=Pair(Text(label,13,Dim),Text(value,13,color,true));
        row.Height=height;return row;
    }

    FrameworkElement Overview()
    {
        var sky=new Grid{Height=P.Configured?254:272,ClipToBounds=true};
        sky.Children.Add(new NightSky {CacheMode=new BitmapCache()});
        var art=new Grid{HorizontalAlignment=HorizontalAlignment.Right,Width=415};
        sky.Children.Add(art);
        var orbitScale=new ScaleTransform();
        aura=new Ambience{LayoutTransform=orbitScale};
        art.Children.Add(aura);
        var friend=new Wisp(P.Configured&&!P.Active) {Width=242,Height=235,Margin=new Thickness(0,-2,0,0)};
        wisp=friend;
        var mascot=Clickable(wisp,"Say hello to Wisp",()=>{
            friend.Cheer();
            aura?.Sparkle();
            var bubble=Pair(Token(friend.Resting?"moon":"spark",Lavender,34).Space(r:12),
                Stack(Text("Wisp",12,Lavender,true),Text(dialogue.Next(friend.Resting),15,White,false,true).Space(t:3)),true);
            bool entering=toast.Visibility!=Visibility.Visible;
            toast.Child=Card(bubble,15,PanelColor,"#40374C",15);
            toast.Visibility=Visibility.Visible;
            toastTimer.Stop();toastTimer.Start();
            if(CanMove&&entering)Enter(toast);
        },true);
        mascot.Background=Paint(Clear);mascot.BorderThickness=new Thickness(0);mascot.Padding=new Thickness(0);
        // Keep hover colors off the illustration and maintain a keyboard focus cue.
        mascot.Template=(ControlTemplate)FindResource("WispControl");
        mascot.MouseMove+=(_,e)=>friend.Follow(e.GetPosition(friend));
        mascot.MouseLeave+=(_,_)=>friend.Follow(null);
        ToolTipService.SetInitialShowDelay(mascot,2400);
        ToolTipService.SetShowDuration(mascot,1200);
        mascot.ToolTip="Say hello to Wisp";
        art.Children.Add(mascot);
        var copy=new Grid();
        copy.ColumnDefinitions.Add(new ColumnDefinition{Width=new GridLength(55,GridUnitType.Star)});
        copy.ColumnDefinitions.Add(new ColumnDefinition{Width=new GridLength(45,GridUnitType.Star)});
        // Only the left panel is hit-testable above the artwork.
        heroState=Text("",11,Lavender,true);
        var dot=new System.Windows.Shapes.Ellipse{Width=7,Height=7};
        dot.SetBinding(System.Windows.Shapes.Shape.FillProperty,new System.Windows.Data.Binding("Foreground"){Source=heroState});
        heroState.FontFamily=new FontFamily("Consolas");
        var tag=Row(dot.Space(r:8),heroState);
        accents.Add(enabled=>Ambience.Loop(dot,OpacityProperty,.35,1,1.35,enabled));
        greeting=Text("",43,White).Space(t:10);
        greeting.FontFamily=new FontFamily("Georgia");
        subheading=Text("",15,"#C0BFC6",false,true).Space(t:5);
        subheading.MaxWidth=403;subheading.HorizontalAlignment=HorizontalAlignment.Left;
        subheading.LineHeight=22;
        bool offer=P.Active&&!P.Automatic&&!P.ChoseSetup&&P.Mode!=Preset.Observe;
        var primary=!P.Configured||offer?ActionButton("Automatic setup",()=>AutomaticSetup(), "shield",true)
            : !P.Active?ActionButton("Resume monitoring",ToggleMonitoring,"play",true)
            : ActionButton("View protection",()=>Navigate(PageKind.Protection),"shield",true);
        primary.Padding=new Thickness(16,11,16,11);
        primary.Background=Accent();primary.BorderBrush=Paint("#827394");
        var more=ActionButton(!P.Configured?"Customize":offer?"Protection":"Activity",
            ()=>{if(!P.Configured)Setup(P);else if(offer)Navigate(PageKind.Protection);else OpenHistory("All");},
            bare:true,color:"#D1C9E0");
        var text=Stack(tag,greeting,subheading,Row(primary,more.Space(l:7)).Space(t:19));
        copy.Children.Add(text.Space(l:32,r:3));sky.Children.Add(copy);
        sky.SizeChanged+=(_,e)=>{
            double width=e.NewSize.Width;
            art.Width=width*.449;
            orbitScale.ScaleX=orbitScale.ScaleY=Math.Min(1,art.Width/320);
            mascot.Width=Math.Min(265,art.Width*.9);
            friend.Width=mascot.Width-14;
            greeting.FontSize=width<780?32:43;
            more.Visibility=width<650&&P.Configured?Visibility.Collapsed:Visibility.Visible;
            primary.Padding=width<650?new Thickness(9,10,9,10):new Thickness(16,11,16,11);

        };

        var quick=Columns(
            Shortcut("scan",Lavender,"Scan a file","Choose or drop a file",ScanFile),
            Shortcut("pulse",Rose,"Test protection","Check sensors and recovery",SelfTest),
            P.Configured?Shortcut("folder",Amber,"Downloads",P.Downloads?"Review checks and settings":"Set up download checks",()=>DownloadOptions(P)):
                Shortcut("target",Amber,"Manage decoys","Choose files and location",()=>Setup(P)));
        // Recreate hosts if the dashboard is rendered more than once.
        if(latest.Parent is Panel old) old.Children.Remove(latest);
        if(summary.Parent is Panel oldPanel)oldPanel.Children.Remove(summary);
        var recent=Card(Stack(Pair(Text("Recent activity",17,White,true),
            ActionButton("View all",()=>{filter="All";search="";Navigate(PageKind.Activity);},bare:true,color:Lavender)),
            latest.Space(t:5)),18);
        var state=Card(Stack(Pair(Text("Protection status",17,White,true),
            Small("right","View protection",()=>Navigate(PageKind.Protection),Dim,18)),summary.Space(t:5)),18);
        ((StackPanel)recent.Child).VerticalAlignment=VerticalAlignment.Top;
        ((StackPanel)state.Child).VerticalAlignment=VerticalAlignment.Top;
        var bottom=Columns(recent,state);
        bottom.ColumnDefinitions[0].Width=new GridLength(56,GridUnitType.Star);
        bottom.ColumnDefinitions[1].Width=new GridLength(44,GridUnitType.Star);
        attention=new Border().Space(t:14);
        var layout=Stack(sky,attention,UpdateBanner(),Text("Quick actions",18,White,true).Space(1,14,0,9),quick,bottom.Space(t:14));
        RefreshOverview();
        return layout;
    }

    Button Shortcut(string icon,string color,string title,string subtitle,Action action)
    {
        var tileIcon=Token(icon,color,36);
        tileIcon.HorizontalAlignment=HorizontalAlignment.Left;
        var arrow=Glyph("up",Quiet,17);
        var glide=new TranslateTransform();
        arrow.RenderTransform=glide;
        var block=Stack(Pair(tileIcon,arrow),
            Text(title,16,White,true).Space(t:9),Text(subtitle,13,Dim,false,true).Space(t:2));
        var button=Clickable(block,title,action);
        button.HorizontalContentAlignment=HorizontalAlignment.Stretch;
        button.BorderBrush=Paint(Line);button.Background=Paint(PanelColor);button.Padding=new Thickness(17,15,17,16);
        var slide=new TranslateTransform();
        button.RenderTransform=slide;
        void Move(double target)
        {
            if(!Motion)return;
            var ease=new CubicEase{EasingMode=EasingMode.EaseOut};
            var duration=TimeSpan.FromMilliseconds(target==0?260:200);
            slide.BeginAnimation(TranslateTransform.YProperty,new DoubleAnimation(target,duration){EasingFunction=ease});
            glide.BeginAnimation(TranslateTransform.XProperty,new DoubleAnimation(-target,duration){EasingFunction=ease});
            glide.BeginAnimation(TranslateTransform.YProperty,new DoubleAnimation(target,duration){EasingFunction=ease});
        }
        button.MouseEnter+=(_,_)=>{Move(-3);button.BorderBrush=Paint("#77"+color[1..]);};
        button.MouseLeave+=(_,_)=>{Move(0);button.BorderBrush=Paint(Line);};
        return button;
    }

    void SelfTest()
    {
        ProtectionCheck? result=null;
        Work("Testing local protection",async ()=>result=await session.Exercise(),()=>ShowCheck(result!));
    }

    internal void ShowCheck(ProtectionCheck result)
    {
        Grid Check(string label,bool? passed)=>StatusRow(label,passed switch {true=>"Passed",false=>"Unverified",_=>"Skipped"},
            passed switch {true=>Mint,false=>Amber,_=>Quiet});
        var list=Stack(
            Check("Temporary file access",result.Sensor.Access),
            Check("Change notification",result.Sensor.Change),
            Rule(),Check("Download watcher",result.Watched),
            Check("Automatic quarantine",result.Held),
            Check("Restore and verify",result.Restored),
            Check("Temporary files removed",result.Cleaned),
            Rule(),Text(result.Watched==null?"This check tested file notifications only.":
                "A harmless file triggered a test verdict in a separate folder. Your downloads and quarantine were left alone.",13,Dim,false,true).Space(t:13),
            Text("This test can’t measure malware detection. It does not stop programs or block network access.",13,Dim,false,true).Space(t:9));
        Modal(result.Passed?"Sensors responded":"Check sensor coverage",
            (result.Scheduled?"Automatic":"Manual")+" test   /   "+result.When.LocalDateTime.ToString("g")+"   /   "+result.ElapsedMs+" ms",
            Card(list,16,Dark),cancel:"Done");
    }

    internal void ScanFile()
    {
        if(working)return;
        var picker=new Microsoft.Win32.OpenFileDialog{Title="Choose a local file for Microsoft Defender",CheckFileExists=true,DereferenceLinks=false};
        if(picker.ShowDialog(this)!=true)return;
        OfferScan(picker.FileName);
    }

    internal void OfferScan(string file)
    {
        if(working)return;
        if(!Path.IsPathFullyQualified(file)||file.StartsWith('\\')||file.IndexOf(':',2)>=0)
        {
            Modal("Choose a local file","Select a single file stored on this PC. Network paths and linked folders are not supported.");
            return;
        }
        var quick=ActionButton("Quick check",()=>RunFileCheck(file,true),"scan",bare:true,color:Lavender);
        quick.HorizontalAlignment=HorizontalAlignment.Left;
        Modal("Scan this file?","Start scan uses Microsoft Defender and may ask for administrator approval. Files up to 32 MiB also get a quick check.",
            Stack(Card(Text(DownloadReport.Display(Path.GetFileName(file)),15,White,true,true),14,Dark),
                quick.Space(t:12),Text("No admin prompt. Checks up to 32 MiB with Windows antivirus, local warnings, program signatures and quarantine matches. Looks inside one ZIP layer. Skips the full Defender scan.",13,Dim,false,true).Space(t:4),
                Rule().Space(t:15),
                Text("The file won’t be launched. Windows antivirus can use its own cloud and quarantine settings.",13,Dim,false,true).Space(t:13)),
                "Start scan",()=>RunFileCheck(file,false),"Cancel");
    }

    void RunFileCheck(string file,bool quick,Candidate? expected=null)
    {
        ScanReport? result=null;
        Work(quick?"Checking file":"Checking file and running Defender",async ()=>{
            result=quick?await session.QuickCheck(file,expected):
                await Defender.Scan(file,session.Vault);
            session.RecordScan(result);
        },()=>ShowScan(result!,true));
    }

    internal void ShowScan(ScanReport report,bool justFinished=false,TimelineItem? row=null)
    {
        var (icon,tone)=report.Outcome switch
        {
            ScanOutcome.Detection or ScanOutcome.QuarantineMatch=>("warn",Rose),
            ScanOutcome.NoDetectionReported=>("scan",Lavender),
            ScanOutcome.Cancelled=>("close",Quiet),
            _=>("eye",Amber)
        };
        var decision=Stack(
                Pair(Token(icon,tone,40).Space(r:13),Stack(
                    Text(report.Title,18,tone,true,true),
                    Text(report.FileName,14,White,true,true).Space(t:5)),true),
                Text(report.Explanation,14,Dim,false,true).Space(t:12));
        var notice=ActivityNotice.Scan(report);
        decision.Children.Add(Text((notice.Label==report.Title?"":notice.Label+"   /   ")+notice.Next,14,tone,true,true).Space(t:9));
        if(!justFinished)
            decision.Children.Add(ActionButton("Scan a file",ScanFile,"scan",bare:true,color:Lavender).Space(t:8));
        if(justFinished&&report.FileStatus is FileState.Checked or FileState.Unknown&&report.Selection is {} choice)
        {
            var hold=ActionButton("Quarantine this file",()=>ConfirmIsolation(choice,()=>ShowScan(report,justFinished,row)),"lock",color:Amber);
            hold.HorizontalAlignment=HorizontalAlignment.Left;
            decision.Children.Add(hold.Space(t:12));
        }
        var body=Stack(Card(decision,16,Dark,Line));
        if(report.Outcome==ScanOutcome.Detection)body.Children.Add(IncidentSteps());
        if(report.FileStatus!=FileState.Unknown)
            body.Children.Add(StatusRow("File recheck",report.FileStatus.ToString(),report.FileStatus==FileState.Checked?White:Amber));
        if(report.Partial)body.Children.Add(StatusRow("Coverage","Partial",Amber));
        if(report.DefenderDetails is {} details&&details!=report.Explanation)
            body.Children.Add(Text("Defender   /   "+details,14,Dim,false,true).Space(t:8));
        if(report.LocalNote is {} local)
        {
            var checks=Stack(Text("PhantomGuard review",14,White,true),
                Text(local,14,Dim,false,true).Space(t:6));
            body.Children.Add(Card(checks,16,Dark,Line).Space(t:9));
        }
        foreach(var hit in report.Findings)
        {
            var detail=Stack(Text(hit.Name,15,White,true,true),
                Text("Severity   /   "+hit.Severity,13,Rose,true,true).Space(t:6),
                Text("Action   /   "+hit.Action,13,White,false,true).Space(t:5));
            body.Children.Add(Card(detail,14,"#120B0D","#3F2529").Space(t:9));
        }
        if(report.Provider!=null)
            body.Children.Add(StatusRow("Windows AMSI",report.Provider,report.Provider=="Malware detected"?Rose:White).Space(t:8));
        if(report.Signature!=null)
            body.Children.Add(StatusRow("Signature",report.Signature,White));
        var facts=Stack(
            report.Quick?StatusRow("Defender","Not requested",White):
            report.DefenderResult==null?StatusRow("Scanner","Microsoft Defender",White):
                StatusRow("Defender",report.DefenderResult,White),
            StatusRow("File size",report.Size,White),
            StatusRow("Report time",report.Finished.LocalDateTime.ToString("g"),White),
            StatusRow("Elapsed",report.Duration,White));
        if(!report.Quick)facts.Children.Add(StatusRow("Exit code",report.Code,Dim));
        body.Children.Add(facts.Space(t:8));
        if(row?.NeedsReview==true)body.Children.Add(ReviewButton(row).Space(t:8));
        if(justFinished)
        {
            string note=session.Events.Temporary?"History is temporary. Save a copy before quitting.":
                session.StorageFault?"Couldn’t save this result to Activity. Save a copy before closing.":
                P.MinimalHistory?"Minimal history is on. Only the result is kept in Activity.":"Reopen this report in Activity → Scans.";
            body.Children.Add(Text(note,13,session.StorageFault?Amber:Dim,false,true).Space(t:5));
        }
        Modal(report.Quick?"Quick check report":"File scan report","",body,"Save report",()=>SaveScanReport(report,justFinished,row),"Done");
    }

    void SaveScanReport(ScanReport report,bool justFinished,TimelineItem? row)
    {
        var picker=new Microsoft.Win32.SaveFileDialog{
            Title="Save file scan report",Filter="Text file (*.txt)|*.txt",DefaultExt=".txt",
            FileName=$"PhantomGuard-scan-{report.Finished.LocalDateTime:yyyyMMdd-HHmmss}.txt",
            OverwritePrompt=false,AddExtension=true};
        if(picker.ShowDialog(this)!=true)return;
        try
        {
            report.SaveText(picker.FileName);
            Dismiss();
            Toast("Scan report saved");
        }
        catch(IOException){Modal("Couldn’t save report","Try a new filename in a writable folder.",null,"Back to report",()=>ShowScan(report,justFinished,row),"Close");}
        catch(UnauthorizedAccessException){Modal("Access denied","Choose a folder you can write to.",null,"Back to report",()=>ShowScan(report,justFinished,row),"Close");}
    }

    void OpenSecurity()
    {
        try{Process.Start(new ProcessStartInfo("windowsdefender://threat"){UseShellExecute=true});Dismiss();}
        catch(Exception ex){Fail(ex);}
    }

    void About()
    {
        Modal("Meet Wisp","PhantomGuard "+GuardSession.Edition+" is a local Windows companion. It needs no account and sends no telemetry.",
            Stack(
                Text("Ctrl+O   Scan a file     /     Ctrl+F   Search activity",13,Lavender,true,true).Space(b:7),
                Setting("target","Decoy alerts","A backup or indexer can trigger a read. Review the event before acting.",new Border()),
                Setting("shield","Download quarantine","Turn on automatic quarantine in Protection. Keep Defender on for real-time blocking. File quarantine can’t stop running apps.",new Border(),Mint),
                Setting("lock","Your control","History stays on this PC. Quitting stops monitors. Use Settings to remove verified markers.",new Border(),Blue),
                Text("GPLv3  •  Updates in Settings  •  Unsigned preview",12,Dim,false,true).Space(t:9)),
            "Windows Security",OpenSecurity);
    }
}
