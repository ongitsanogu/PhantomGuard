// SPDX-License-Identifier: GPL-3.0-only
using System.Windows;
using System.Diagnostics;
using System.Windows.Controls;
using PhantomGuard.Guard;
using static PhantomGuard.Desktop.Ui;

namespace PhantomGuard.Desktop;

internal sealed partial class MainWindow
{
    static string Explain(Preset preset)=>preset switch
    {
        Preset.Balanced=>"Group routine accesses and alert on changes or multiple decoys.",
        Preset.Strict=>"Also alert on isolated access and prioritize startup changes.",
        _=>"Record events without desktop alerts, automatic quarantine or decoy repair."
    };
    static Button Select(string title,string note,string icon,bool active,Action action)
    {
        var line=Pair(Pair(Token(icon,active?Lavender:Dim).Space(r:13),TitlePair(title,note,14).Space(r:7),true),
            active?Glyph("check",Mint):new Border{Width=20});
        var b=Clickable(line,title,action);
        b.HorizontalContentAlignment=HorizontalAlignment.Stretch;
        b.Foreground=Paint(White);b.Padding=new Thickness(13);
        b.Background=active?SelectionFill:Paint(Dark);
        b.BorderBrush=Paint(active?"#655974":Line);
        return b.Space(b:8);
    }

    FrameworkElement Presets(Preference draft,Action<Preset> pick)
    {
        var rows=Stack();
        foreach(var mode in Enum.GetValues<Preset>())
        {
            string key=mode==Preset.Balanced?"shield":mode==Preset.Strict?"radar":"eye";
            rows.Children.Add(Select(mode.ToString(),Explain(mode),key,draft.Mode==mode,()=>pick(mode)));
        }
        return rows;
    }
    void Setup(Preference draft)
    {
        if(!draft.Configured&&draft.Decoys.SequenceEqual(Templates.Starter())&&draft==P)
            draft=draft with {Decoys=Templates.Full()};
        var options=Presets(draft,mode=>Setup(draft with {Mode=mode}));
        Modal("1 of 3   •   Choose a preset","These are alert settings. Microsoft Defender continues to handle malware blocking. You can change the preset later.",options,
            "Continue",()=>EditDecoys(draft,true),"Not now");
    }
    static string PlaceLabel(Location place)=>place switch
    {
        Location.Private=>"App folder",Location.Desktop=>"Desktop",_=>"Documents"
    };

    void EditDecoys(Preference draft,bool setup=false,string group="Wallets")
    {
        bool valid=true;
        var places=new List<FrameworkElement>();
        foreach(var location in Enum.GetValues<Location>())
        {
            var b=ActionButton(PlaceLabel(location),()=>EditDecoys(draft with {Place=location},setup,group),primary:draft.Place==location);
            b.Padding=new Thickness(8,9,8,9);
            places.Add(b);
        }
        string folder;
        try
        {
            folder=GuardPaths.Folder(draft.Place,session.Root);
            GuardPaths.ValidateFolder(Directory.Exists(folder)?folder:Path.GetDirectoryName(folder)!);
        }
        catch(Exception) {folder="Unavailable or synced folder. Choose a different location.";valid=false;}
        var body=Stack(Text("Location",14,White,true).Space(b:10),Columns(places.ToArray()),
            Text(folder,12,valid?Dim:Amber,false,true).Space(t:8,b:13),Rule());
        void Set(Bait[] items)=>EditDecoys(draft with {Decoys=items},setup,group);
        var choices=Row();
        foreach(var (label,items) in new (string,Bait[])[]{("Starter 3",Templates.Starter()),($"All {Templates.All.Count}",Templates.Full()),("Clear",[])})
        {
            var choice=ActionButton(label,()=>Set(items),bare:true,color:Lavender);
            choice.Padding=new Thickness(9,8,9,8);
            choices.Children.Add(choice);
        }
        body.Children.Add(Pair(Text($"{draft.Decoys.Length} of {Templates.All.Count} selected",14,White,true),choices).Space(t:4,b:6));
        var families=Templates.All.Select(t=>t.Family).Distinct().Select(name=>{
            var tab=ActionButton(name,()=>EditDecoys(draft,setup,name),primary:group==name);
            tab.Padding=new Thickness(2,7,2,7);
            return (FrameworkElement)tab;
        });
        body.Children.Add(Columns(families.ToArray()).Space(b:7));
        foreach(var item in Templates.All.Where(t=>t.Family==group))
        {
            var type=item.Type;
            body.Children.Add(Pair(Row(Glyph("file",Blue,16),Text(item.File,14,White).Space(l:10)),
                Switch(draft.Decoys.Contains(type),item.File,on=>{
                    var set=draft.Decoys.ToHashSet();
                    if(on)set.Add(type);else set.Remove(type);
                    Set(set.Order().ToArray());
                })).Space(4,3,0,3));
        }
        if(!setup)body.Children.Add(Text("Only unchanged markers created by PhantomGuard are removed when moving or disabling them.",12,Dim,false,true));
        else body.Children.Add(ActionButton("Back to presets",()=>Setup(draft),bare:true,color:Lavender));
        if(draft.Decoys.Length==0&&!draft.StartupWatch&&!draft.DefenderWatch&&!draft.Downloads)
        {
            body.Children.Add(Text("Select a decoy or enable another monitor first.",13,Amber,false,true));
            valid=false;
        }
        Modal(setup?"2 of 3   •   Decoy files":"Manage decoys",
            "The files contain invented, unusable data. Search, antivirus and backup apps may also open them. Existing files are left alone.",
            body,valid?(setup?"Continue":"Apply changes"):null,()=>{
                if(setup)FinishSetup(draft);else Save(draft);
            },"Cancel");
    }

    void FinishSetup(Preference draft)
    {
        var body=Stack(
            Setting("power","Start with Windows","Launch automatically when you sign in to this account.",Switch(draft.StartWithWindows,"Start with Windows",
                on=>FinishSetup(draft with {StartWithWindows=on,StartupChosen=true}))),
            Setting("moon","Keep watching when closed","Close to the system tray. Quit from the tray menu.",Switch(draft.Tray,"Keep watching when closed",
                on=>FinishSetup(draft with {Tray=on}))),
            Setting("shield","Defender notifications","Read available Windows Defender events.",Switch(draft.DefenderWatch,"Defender notifications",
                on=>FinishSetup(draft with {DefenderWatch=on}))),
            Setting("screen","Sign-in changes","Watch your account’s startup entries.",Switch(draft.StartupWatch,"Sign-in changes",
                on=>FinishSetup(draft with {StartupWatch=on}))),
            Rule(),Text("Activity stays local for 30 days by default. This preview uses manual updates and never checks online.",13,Dim,false,true).Space(t:14),
            ActionButton("Back to decoys",()=>EditDecoys(draft,true),bare:true,color:Lavender).Space(t:6));
        bool canStart=draft.Decoys.Length>0||draft.StartupWatch||draft.DefenderWatch;
        if(!canStart)body.Children.Add(Text("Choose at least one monitor to continue.",13,Amber));
        Modal("3 of 3   •   Your preferences",$"{draft.Mode} preset   /   {draft.Decoys.Length} decoys   /   {PlaceLabel(draft.Place)}",body,
            canStart?"Start monitoring":null,()=>Save(draft with {Configured=true,ChoseSetup=true,Monitoring=true},()=>{
                Navigate(PageKind.Overview);
                Modal("Review your coverage","The dashboard shows which checks are available. Test file access and change notifications with a temporary local marker.",
                    null,"Test sensors",SelfTest,"View overview");
            }),"Cancel");
    }

    void ChoosePreset(Preference draft)
    {
        Modal("Protection preset","Presets change how Wisp prioritizes notifications. Reader response requires separate setup.",
            Presets(draft,mode=>ChoosePreset(draft with {Mode=mode})),"Apply preset",()=>Save(draft),"Cancel");
    }

    bool showIntact;
    FrameworkElement Protection()
    {
        var content=Stack();
        if(!P.Configured)
        {
            content.Children.Add(Card(Setting("shield","Set up local monitoring","Review the preset, marker location and startup choices.",
                ActionButton("Get started",()=>Setup(P),primary:true)),18,PanelColor,"#332E3C").Space(b:16));
        }
        else
        {
            var start=ActionButton(P.Active?"Pause":"Resume",ToggleMonitoring,P.Active?"pause":"play",!P.Active);
            content.Children.Add(Card(Stack(
                Setting("power",P.Active?"Monitoring enabled":"Monitoring paused",
                    P.Active?"Review each monitor below.":P.ResumeAt is {} until?"Resumes at "+until.LocalDateTime.ToString("g")+".":"Checks stay paused until you resume.",start,P.Active?Mint:Amber),
                Rule(),Setting("shield",P.Mode+" preset",Explain(P.Mode),ActionButton("Change",()=>ChoosePreset(P)))),17).Space(b:16));
        }

        if(Recovery.Pending)content.Children.Add(RecoveryCard().Space(b:16));
        else if(P.Configured)content.Children.Add(ResponseCard(session.Response).Space(b:16));
        content.Children.Add(LaunchCard().Space(b:16));
        if(P.Configured)content.Children.Add(AutomationCard().Space(b:16));
        var markers=Stack(Pair(TitlePair("Decoy files",P.Configured?PlaceLabel(P.Place)+"  /  "+P.Decoys.Length+" selected":"No files have been created by setup."),
            ActionButton("Manage",()=>{if(P.Configured)EditDecoys(P);else Setup(P);})));
        if(P.Configured)
        {
            var states=session.Markers.States;
            bool collapsed=P.Decoys.Length>6&&P.Active;
            if(collapsed)
            {
                var expand=ActionButton(showIntact?"Hide armed files":"Show armed files",()=>{showIntact=!showIntact;Render(false);},bare:true,color:Lavender);
                markers.Children.Add(Pair(Text($"{states.Count(s=>s.Armed)} of {P.Decoys.Length} armed",14,White,true),expand).Space(t:8));
            }
            foreach(var type in P.Decoys)
            {
                var state=states.FirstOrDefault(x=>x.Type==type);
                if(collapsed&&!showIntact&&state?.Armed==true)continue;
                markers.Children.Add(Rule().Space(t:10));
                markers.Children.Add(Setting("file",Decoys.Label(type),Decoys.FileName(type),
                    Badge(state?.Note??(P.Active?"Unavailable":"Paused"),state?.Armed==true?Mint:Amber),Blue));
            }
            if(P.Decoys.Length>0)
                markers.Children.Add(Setting("refresh","Repair missing decoys",P.Mode==Preset.Observe?"Suspended in Observe.":
                    "Recreate missing PhantomGuard markers automatically. Leave changed files alone.",
                    Switch(P.RepairDecoys,"Repair missing decoys",on=>Save(P with {RepairDecoys=on})),Blue));
            if(P.Active&&P.Decoys.Length>0)
                markers.Children.Add(StatusRow("Change notifications",session.Markers.WatchingChanges?"On":"Unavailable",
                    session.Markers.WatchingChanges?Mint:Amber));
            if(P.Active)
            {
                var shortcuts=new WrapPanel();
                shortcuts.Children.Add(ActionButton("Test protection",SelfTest,"pulse").Space(r:8,b:5));
                shortcuts.Children.Add(ActionButton("Restart checks",Restart,"refresh").Space(r:8,b:5));
                if(P.Decoys.Length>0)shortcuts.Children.Add(ActionButton("Open folder",OpenDecoys,"folder").Space(r:8,b:5));
                if(states.Any(x=>x.Note=="Missing or changed"))
                    shortcuts.Children.Add(ActionButton("Repair missing",Repair,"plus").Space(b:5));
                markers.Children.Add(shortcuts.Space(t:10));
            }
        }
        content.Children.Add(Card(markers).Space(b:16));
        string checkedAt=session.Antivirus.Checked==default?"":$"  ·  Checked {session.Antivirus.Checked.LocalDateTime:g}";
        var sources=Stack(Pair(TitlePair("Windows signals","Checks are local to this PC."),
            ActionButton("Windows Security",OpenSecurity,"up")),Rule().Space(t:14),
            Setting("shield","Microsoft Defender",session.Antivirus.Note+checkedAt,
                ActionButton("Check status",CheckDefender),session.Antivirus.RealTime==true?Mint:session.Antivirus.Checked==default?Dim:Amber));
        if(P.Configured)
        {
            string Note(bool on,string note)=>!P.Active?"Paused":on?note:"Unavailable or waiting for Windows";
            sources.Children.Add(Rule());
            sources.Children.Add(StatusRow("Security intelligence",session.Antivirus.Definitions,session.Antivirus.Outdated?Amber:Dim));
            sources.Children.Add(Rule());
            sources.Children.Add(Setting("bell","Defender alerts",!P.DefenderWatch?"Disabled":Note(session.DefenderEvents,"Listening for detections, blocked actions and protection changes"),
                Switch(P.DefenderWatch,"Defender alerts",on=>Save(P with {DefenderWatch=on}))));
            sources.Children.Add(Rule());
            sources.Children.Add(Setting("screen","Sign-in watch",!P.StartupWatch?"Disabled":Note(session.LoginEvents,$"Checking current-user entries every {P.LoginSeconds} seconds"),
                Switch(P.StartupWatch,"Sign-in watch",on=>Save(P with {StartupWatch=on}))));
            if(P.StartupWatch)
                sources.Children.Add(Setting("history","Compare across launches","Compare with the last list of sign-in fingerprints on this PC. Ignore snapshots older than 7 days.",
                    Switch(P.CompareSignIn,"Compare across launches",on=>Save(P with {CompareSignIn=on}))));
            sources.Children.Add(Rule());
            sources.Children.Add(Setting("eye","Windows read attribution",P.Audit ?
                Note(session.AuditEvents,"Listening for existing file audit records. Windows may omit reads.") :
                "Optional. Use existing file audit records for decoys only. Requires access to the Security log.",
                Switch(P.Audit,"Windows read attribution",on=>Save(P with {Audit=on,CheckReaders=on&&P.CheckReaders}))));
            sources.Children.Add(Rule());
            sources.Children.Add(Setting("radar","Reader review",ReaderStatus(),ActionButton("Configure",()=>ReaderOptions(P))));
        }
        content.Children.Add(Card(sources));
        content.Children.Add(Text("A conflicting file access is a signal, not proof of theft. Readers stay unknown unless Windows supplies a matching audit event. PhantomGuard doesn’t alter auditing policy.",13,Dim,false,true).Space(3,14,0,10));
        return content;
    }
    void Restart()=>Work("Restarting local checks",()=>Task.Run(session.Begin),()=>{Render(false);Toast("Checks restarted. Review individual results.");});
    void OpenDecoys()
    {
        try
        {
            var folder=GuardPaths.Folder(P.Place,session.Root);
            GuardPaths.ValidateFolder(folder);
            Process.Start(new ProcessStartInfo(folder){UseShellExecute=true,Verb="open"});
        }
        catch(Exception ex){Fail(ex);}
    }
    void Repair()=>Modal("Recreate missing decoys?","Only missing files will be recreated. Existing and changed files will be left alone.",
        null,"Repair missing",()=>Work("Reviewing decoys",()=>Task.Run(session.RepairMissing),()=>Render(false)),"Cancel");
    void CheckDefender()=>Work("Checking Defender",session.RefreshHealth,()=>{Render(false);Toast(session.Antivirus.Note);});
    void ToggleMonitoring()
    {
        if(!P.Active){Save(P with {Monitoring=true});return;}
        ChoosePause();
    }
}
