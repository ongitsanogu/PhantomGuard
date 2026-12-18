// SPDX-License-Identifier: GPL-3.0-only
using System.Windows;
using System.Windows.Controls;
using PhantomGuard.Guard;
using static PhantomGuard.Desktop.Ui;

namespace PhantomGuard.Desktop;
internal sealed partial class MainWindow
{
    internal void OpenHistory(string tab)
    {
        filter=tab;
        search="";
        Navigate(PageKind.Activity);
    }

    void AutomaticSetup(Preference? choices=null)
    {
        var info=session.Startup;
        bool invalid=info.State is StartupState.Conflict or StartupState.Unavailable;
        var next=choices??P.WithAutomation();
        if(invalid&&!P.WantsStartup)next=next with {StartWithWindows=false};
        string path;
        try {path=GuardPaths.Folder(next.Place,session.Root);}
        catch(Exception){path="The selected decoy location is unavailable. Manage it in Protection.";}
        var body=Stack(
            Card(Stack(
                Row(Glyph("shield",Lavender,18).Space(r:8),Text(next.Mode+"   /   Downloads",15,White,true)),
                Text("Apps, scripts, shortcuts and ZIPs up to 32 MiB. Includes new arrivals and the last 7 days.",13,Dim,false,true).Space(t:6),
                Text(Vault.Inbox+"   /   Top level only",13,Lavender,false,true).Space(t:5)),13,Dark),
            Setting("lock","Automatic quarantine","For malware detections or exact copies of manual holds, verify an encrypted copy, then remove the original. Restore in Quarantine.",new Border(),Amber));
        if(next.Decoys.Length>0)
        {
            body.Children.Add(Rule());
            body.Children.Add(Setting("target",$"{next.Decoys.Length} synthetic decoys",
                "Replace missing markers only. Existing files stay intact.\n"+path,new Border()));
        }
        if(session.StandardDownloads==false)body.Children.Insert(1,Text("Windows Downloads is redirected. Only the local folder shown here will be monitored.",13,Amber,false,true).Space(t:8));
        body.Children.Add(Rule());
        body.Children.Add(Setting("pulse","Daily protection test","Check sensors and recovery with harmless test files.",new Border(),Mint));
        body.Children.Add(Rule());
        if(next.StartupWatch)
        {
            body.Children.Add(Setting("history","Sign-in changes","Compare startup apps using 7 days of local fingerprints.",
                Switch(next.CompareSignIn,"Compare across launches",on=>AutomaticSetup(next with {CompareSignIn=on}))));
            body.Children.Add(Rule());
        }
        if(invalid)
            body.Children.Insert(0,Text("Windows startup is unavailable. Existing shortcuts will stay unchanged.",13,Amber,false,true).Space(t:4,b:9));
        else
        {
            bool switching=info.State==StartupState.OtherCopy;
            string description=switching?"Use this copy instead of "+info.Target+" at your next sign-in.":
                next.CanStartInTray?"Start quietly in the tray when you sign in.":"Show the dashboard when you sign in.";
            body.Children.Insert(0,Setting("power","Start with Windows",description,Switch(next.WantsStartup,"Start with Windows",
                on=>AutomaticSetup(next with {StartWithWindows=on,StartupChosen=true}))));
            if(switching&&!next.WantsStartup)
                body.Children.Insert(1,Text("The other copy’s shortcut will be left alone.",13,Amber,false,true).Space(b:7));
        }
        if(!P.Tray)
            body.Children.Add(Setting("moon","Keep watching when closed","The current preference stops checks when you close the window.",
                Switch(next.Tray,"Keep watching when closed",on=>AutomaticSetup(next with {Tray=on}))));
        if(!P.Active&&P.Configured)body.Children.Add(Text("This resumes monitoring.",13,Amber,false,true).Space(b:7));
        if(P.Mode==Preset.Observe)body.Children.Add(Text("This switches Observe to Balanced.",13,Amber,false,true).Space(b:7));
        foreach(var setting in body.Children.OfType<Grid>())setting.Margin=new Thickness(0,8,0,8);
        body.Children.Add(Text("Keep Defender on. Files can run before checks finish. Windows antivirus uses its own cloud settings.",
            13,Dim,false,true).Space(t:9));
        Modal("Automatic protection",session.RecoveryNeeded?"Setup will keep a local backup of the unreadable configuration. Existing markers of unknown ownership will be left alone.":
            "Wisp checks files and retries interrupted monitors while running.",body,
            "Enable protection",()=>Save(next,()=>{
                Navigate(PageKind.Overview);
                Toast(session.Issue??"Automatic settings saved. Review live status in Protection.",session.Issue==null?Mint:Amber);
            },!invalid&&(next.WantsStartup||info.State==StartupState.Registered),info.State==StartupState.OtherCopy?info.Target:null),"Cancel");
    }

    void DownloadOptions(Preference draft)
    {
        var status=session.Downloads;
        bool active=P.Active&&status.Watching;
        var body=Stack(Card(Stack(
            Text(Vault.Inbox,14,White,true,true),
            Text("Top level only   /   Programs, scripts and shortcuts up to 32 MiB",13,Dim,false,true).Space(t:5),
            StatusRow("Monitor",!P.Downloads?"Off":!P.Active?"Paused":active?"Watching":"Unavailable",active?Mint:Amber),
            StatusRow("Queued",status.Searching?"Finding recent files":status.Waiting.ToString(),White),
            StatusRow("Last check",status.LastCheck?.LocalDateTime.ToString("g")??"None this session",Dim)),14,Dark),
            Setting("scan","New download checks","Use Windows antivirus, local warnings and offline signature checks for programs.",
                Switch(draft.Downloads,"New download checks",on=>DownloadOptions(on?draft with {Downloads=true}:draft.WithoutDownloads()))));
        if(draft.Downloads)
        {
            body.Children.Add(Rule());
            body.Children.Add(Setting("lock","Auto quarantine",draft.Mode==Preset.Observe?
                "Suspended in Observe. Switch to Balanced or Strict first.":
                "For antivirus malware detections or exact copies of manual holds. Remove the original only after verifying an encrypted copy.",
                Switch(draft.AutoQuarantine,"Auto quarantine",on=>DownloadOptions(draft with {AutoQuarantine=on})),Amber));
            body.Children.Add(Rule());
            body.Children.Add(Setting("folder","Inspect ZIP downloads","Check eligible programs and scripts inside one ZIP layer in memory. An antivirus malware detection can isolate the entire ZIP.",
                Switch(draft.InspectArchives,"Inspect ZIP downloads",on=>DownloadOptions(draft with {InspectArchives=on}))));
            body.Children.Add(Rule());
            body.Children.Add(Setting("history","Catch up automatically","Check files created or changed in the last 7 days at startup and every 30 minutes. Store local fingerprints of file details for up to 7 days to skip repeats.",
                Switch(draft.CatchUp,"Catch up automatically",on=>DownloadOptions(draft with {CatchUp=on}))));
            if(status.Partial)body.Children.Add(Text("Some files could not be checked. Automatic catch-up retries when available.",13,Amber,false,true).Space(b:6));
        }
        var buttons=new WrapPanel();
        buttons.Children.Add(ActionButton("Download history",()=>OpenHistory("Downloads"),"history",bare:true,color:Lavender));
        if(active&&P.CatchUp&&draft==P)
        {
            var recheck=ActionButton("Recheck recent files",RecheckRecent,"refresh",bare:true,color:Lavender);
            recheck.IsEnabled=!status.Searching&&status.Waiting==0;
            buttons.Children.Add(recheck);
        }
        body.Children.Insert(1,buttons.Space(t:6));
        if(session.StandardDownloads==false)body.Children.Insert(1,Text("Windows Downloads points elsewhere. Files at that location are outside this monitor.",13,Amber,false,true).Space(t:9));
        body.Children.Add(Text("Windows antivirus may use its own cloud settings. Running apps are unaffected. A file may open before the check finishes.",13,Dim,false,true).Space(t:7));
        Modal("Downloads","",body,"Apply changes",()=>Save(draft),"Cancel");
    }

    void RecheckRecent()
    {
        Dismiss();
        if(session.CheckRecent())Toast("Checking recent downloads. Results appear in Activity.");
        else Toast("The download monitor is busy or unavailable.",Amber);
    }

    FrameworkElement AutomationCard()
    {
        var active=session.DownloadEvents&&P.CanQuarantine;
        var status=!P.Active?"Paused":P.Mode==Preset.Observe?"Observe":!P.Downloads?"Off":
            !session.DownloadEvents?"Unavailable":active?"Auto quarantine":"Checks only";
        var intro=Pair(Text("Automatic protection",17,White,true,true),Badge(status,active?Mint:Amber));
        var controls=Stack(intro.Space(b:5));
        if(!P.Automatic||P.Mode==Preset.Observe)
        {
            controls.Children.Add(Setting("spark","Automatic setup","Review catch-up, quarantine, decoy repair and daily testing together.",
                ActionButton("Set up",()=>AutomaticSetup(),primary:true)));
            controls.Children.Add(Rule());
        }
        var descriptive=!P.Downloads?"Optional local review and Windows antivirus checks.":
            !P.Active?"Checks are paused.":!session.DownloadEvents?"Monitor unavailable. Retrying automatically.":
            session.StandardDownloads==false?"Redirected Downloads is outside coverage. See Options.":
            session.Downloads.Searching?"Checking the last seven days.":session.Downloads.Waiting>0?$"{session.Downloads.Waiting} queued.":
            "Watching the top level of Downloads.";
        controls.Children.Add(Setting("folder","New download checks",descriptive,Row(
            ActionButton("Options",()=>DownloadOptions(P),bare:true,color:Lavender).Space(r:9),
            Switch(P.Downloads,"New download checks",on=>{
                if(!on)Save(P.WithoutDownloads());else DownloadOptions(P with {Downloads=true});
            })),Blue));
        controls.Children.Add(Rule());
        controls.Children.Add(Setting("lock","Auto quarantine",P.Mode==Preset.Observe?"Automatic isolation is suspended in Observe.":
            "Isolate malware detections and byte-for-byte copies of manual holds.",
            Switch(P.AutoQuarantine,"Auto quarantine",SetQuarantine),Amber));
        controls.Children.Add(Rule());
        string last=session.Checking?"Testing local protection…":session.LastCheck is {} check?
            (check.Passed?"Passed":"Needs review")+"   /   "+check.When.LocalDateTime.ToString("g"):
            "Check sensors and recovery with harmless temporary files.";
        var actions=Row();
        if(session.LastCheck is {} previous)actions.Children.Add(ActionButton("Results",()=>ShowCheck(previous),bare:true,color:Lavender).Space(r:9));
        actions.Children.Add(Switch(P.DailyTest,"Daily protection test",on=>Save(P with {DailyTest=on})));
        controls.Children.Add(Setting("pulse","Daily protection test",last,actions,Mint));
        return Card(controls);
    }

    void SetQuarantine(bool on)
    {
        if(!on){Save(P with {AutoQuarantine=false});return;}
        if(P.Mode==Preset.Observe){Modal("Observe is active","Choose Balanced or Strict before enabling automatic quarantine.");return;}
        Modal("Enable automatic quarantine?",
            "This enables new download checks. Windows antivirus may use its own cloud settings. PhantomGuard will isolate eligible downloads up to 32 MiB if antivirus detects malware or their contents match a manual hold.",
            Card(Text("Only directly inside "+Vault.Inbox+". The original is removed after verifying an encrypted copy. Restore from Quarantine with this Windows account. A file can run before the check finishes. Running apps won’t stop.",14,Dim,false,true),14,Dark),
            "Enable quarantine",()=>Save(P with {Downloads=true,AutoQuarantine=true}),"Cancel");
    }

    void ChoosePause(int minutes=0)
    {
        var choices=new WrapPanel();
        foreach(var (duration,label) in new[]{(15,"15 minutes"),(60,"1 hour"),(0,"Until I resume")})
            choices.Children.Add(ActionButton(label,()=>ChoosePause(duration),primary:duration==minutes).Space(r:7,b:6));
        string effect=minutes==0?"PhantomGuard stays paused across sign-ins until you resume.":
            "When the timer ends, monitoring resumes automatically if PhantomGuard is running, or at its next launch.";
        Modal("Pause local monitoring?","This stops PhantomGuard checks. Decoys and quarantine remain in place. Defender settings are unchanged.",
            Stack(choices,Text(effect,13,Dim,false,true).Space(t:7)),"Pause",()=>
                Save(P with {Monitoring=false,ResumeAt=minutes==0?null:DateTimeOffset.UtcNow.AddMinutes(minutes)}),"Cancel");
    }
}
