// SPDX-License-Identifier: GPL-3.0-only
using System.Windows;
using PhantomGuard.Guard;
using static PhantomGuard.Desktop.Ui;
using Snapshot=PhantomGuard.Guard.ReaderStatus;

namespace PhantomGuard.Desktop;

internal sealed partial class MainWindow
{
    const string Scope="The pause targets one process. Network filters cover this account and executable path, including later launches. A shared executable name can prevent filtering. Internet blocking is unverified.";

    static FrameworkElement Restrictions(Snapshot state)=>Stack(
        StatusRow("Process pause",state.Paused?"Paused":state.Held?"Unconfirmed":"None",state.Paused?Lavender:state.Held?Amber:Dim,35),
        StatusRow("Network filters",state.Filtered?"Installed":state.Held?"Unconfirmed":"None",state.Filtered?Lavender:state.Held?Amber:Dim,35),
        StatusRow("Traffic denial","Unverified",Amber,35));

    ReaderRecovery Recovery=>ReaderRecovery.For(session);
    FrameworkElement RecoveryCard()=>Card(Setting("warn","Review previous reader session",ReaderRecovery.Warning,
        ActionButton("Review interruption",()=>Modal("Reader session interrupted",ReaderRecovery.Warning,
            Text("Keep the app closed. Review Activity and check the app in Windows before setting up response again. Acknowledging clears this reminder only. It cannot resume an app or restore protection.",14,Dim,false,true),
            "Acknowledge",()=>Work("Clearing reminder",()=>Task.Run(Recovery.Acknowledge),()=>{trayChanged();Render(false);}),"Keep reminder")),Amber),16);

    internal FrameworkElement ResponseCard(Snapshot state)
    {
        var action=state.Held?ActionButton("Review incident",()=>ReviewIncident(state)):
            state!=Off?ActionButton("Stop response",StopResponse):ActionButton("Set up response",SetupResponse);
        var body=Stack(Setting("radar",session.DownloadResponse?"Running downloads  /  Preview":"Reader response  /  Preview",
            state.Held?state.App+" · "+state.Detail:state.Armed?"Armed this session · "+state.Detail:state.Detail,
            action,state.Held?Amber:Lavender));
        if(state.Held)body.Children.Add(Restrictions(state));
        if(state==Off)
        {
            body.Children.Add(Rule());
            body.Children.Add(Setting("shield","Running downloads  /  Preview",
                "Off · Check new app launches without waiting for a decoy read. Choose one response mode per session.",
                ActionButton("Review launch response",SetupDownloadResponse)));
        }
        return Card(body,16);
    }

    void SetupDownloadResponse()
    {
        bool ready=P.Active&&P.Downloads&&P.Mode!=Preset.Observe&&session.DownloadEvents&&session.StandardDownloads==true;
        var body=Stack(
            Text("Requires Windows 11 x64, administrator rights and existing Process Creation success auditing. Use Balanced or Strict with active checks on the standard local Downloads folder.",14,ready?Dim:Amber,false,true),
            Text("After you enable this session, Windows launch records can trigger a check of eligible EXEs directly in Downloads for this account. No decoy read is required.",14,Dim,false,true).Space(t:12),
            Text("Only a verified running instance with a Windows antivirus malware verdict or an exact manual quarantine match qualifies. PhantomGuard attempts a temporary pause and network filters for one incident at a time.",14,Dim,false,true).Space(t:12),
            Text(Scope,14,Dim,false,true).Space(t:12),
            Text("The app has already started and could send data first. Short-lived apps, missing events and unknown threats can be missed. Pausing may interrupt work. Decoy response stays off during this session.",14,Amber,false,true).Space(t:12));
        Modal("Check running downloads?","This optional session starts after confirmation. It does not prevent launch or change Windows audit policy.",body,
            ready?"Enable this session":null,()=>Work("Checking launch monitoring",()=>Task.Run(()=>Recovery.Start(session.StartDownloadResponse)),()=>Render(false)),"Cancel");
    }

    // Guard exposes the inactive snapshot through Response, with no public session flag.
    internal static readonly Snapshot Off=new(false,"",false,false,"Off for this session");

    void SetupResponse()
    {
        bool ready=P.Active&&P.Mode!=Preset.Observe&&P.Place==Location.Private&&
            P.Decoys.Length>=P.Threshold&&P.Decoys.Select(m=>Templates.Get(m).Family).Distinct().Count()>=2;
        var body=Stack(
            Text($"Use active Balanced or Strict monitoring with at least {P.Threshold} App folder decoys across two or more groups. Requires Windows 11 x64, administrator rights and existing File System success auditing.",14,ready?Dim:Amber,false,true),
            Text("Setup adds temporary read audit rules to private decoys as needed and verifies every selected file. It leaves Windows audit policy unchanged.",14,Dim,false,true).Space(t:12),
            Text($"Only eligible apps directly in your standard Downloads folder qualify. The same process must read at least {P.Threshold} decoys across multiple groups in {P.GroupSeconds} seconds and trigger a Windows antivirus malware verdict or match a manual quarantine by exact hash.",14,Dim,false,true).Space(t:12),
            Text(Scope,14,Dim,false,true).Space(t:12),
            Text("One incident at a time. Unknown threats can be missed. Pausing an app may interrupt work. Restrictions are temporary and can end when the session closes.",14,Amber,false,true).Space(t:12));
        Modal("Enable reader response?","For this session only, automatically attempt to pause qualifying apps and restrict their network access.",body,
            ready?"Enable this session":null,()=>Work("Verifying private decoys",()=>Task.Run(()=>Recovery.Start(session.StartResponse)),()=>Render(false)),"Cancel");
    }

    void StopResponse()=>Work("Stopping reader response",()=>Task.Run(()=>Recovery.Stop(session)),()=>Render(false));

    Snapshot? presented;
    bool waitingForDialog;
    internal void PresentHold()
    {
        if(closed)return;
        var state=session.Response;
        if(dialogView?.Tag is Snapshot reviewed&&!ReferenceEquals(reviewed,state))
        {
            presented=null;
            Modal("Incident changed","The earlier controls are out of date. No action was taken from this dialog.",
                state.Held?Restrictions(state):Text("There is no current hold.",14,Dim),
                state.Held?"Review incident":null,()=>ReviewIncident(state),"Close");
            return;
        }
        if(!state.Held){presented=null;return;}
        if(ReferenceEquals(state,presented))return;
        if(CanNavigate){ReviewIncident(state);return;}
        // Let an existing confirmation or file operation finish. Re-read the
        // live snapshot after dismissal instead of retaining a queued action.
        if(waitingForDialog)return;
        waitingForDialog=true;
        overlay.IsVisibleChanged+=OnDialogVisibility;
    }

    void OnDialogVisibility(object sender,DependencyPropertyChangedEventArgs args)
    {
        if(overlay.Visibility==Visibility.Visible)return;
        overlay.IsVisibleChanged-=OnDialogVisibility;
        waitingForDialog=false;
        Dispatcher.BeginInvoke(PresentHold);
    }

    internal void ReviewIncident(Snapshot expected,bool quitting=false)
    {
        if(!expected.Held||working)return;
        if(!ReferenceEquals(expected,session.Response))
        {
            Render(false);
            Modal("Incident changed","Review the latest conditions in Protection. No action was taken.");
            return;
        }
        presented=expected;
        var details=Stack(Text(expected.App,16,White,true,true),Text(expected.Detail,14,Dim,false,true).Space(t:5),
            Restrictions(expected),Text(Scope,13,Dim,false,true),
            Text("If you don’t recognize this app, keep controls in place. Check Windows Security and review recent activity before deciding.",14,White,false,true).Space(t:12),
            Text("Releasing removes any temporary filters and resumes a paused app. It could continue running and sending data. File quarantine is unchanged.",14,Amber,false,true).Space(t:12));
        if(expected.Paused)
            details.Children.Add(ActionButton("Review ending app",()=>{
                Modal("End this paused app?",expected.App,
                Stack(Restrictions(expected),Text("Unsaved work will be lost. This ends only this instance. The file stays on disk unless quarantined separately. Other processes may still run.",14,Amber,false,true)),
                "End app",()=>Work("Confirming app exit",()=>Task.Run(()=>session.EndPausedReader(expected)),()=>Render(false)),
                "Keep controls",true);
                dialogView!.Tag=expected;
            },color:Rose).Space(t:14));
        Modal(quitting?"Quit blocked":session.DownloadResponse?"Review running download":"Review reader incident",
            quitting?"Quitting could release this app. Review it first, then quit separately.":"Closing this review leaves the current controls in place.",
            details,"Review release",()=>{
                Modal(session.DownloadResponse?"Release this app?":"Release this reader?",expected.App,
                Stack(Restrictions(expected),Text("This app may resume work and network activity immediately. Reader response stays on if still armed.",14,Amber,false,true)),
                session.DownloadResponse?"Release app":"Release reader",()=>Work("Releasing app",()=>Task.Run(()=>session.ReleaseReader(expected)),()=>Render(false)),
                "Keep controls",true);
                dialogView!.Tag=expected;
            },"Keep controls");
        dialogView!.Tag=expected;
    }
}
