// SPDX-License-Identifier: GPL-3.0-only
using System.Windows;
using System.Windows.Controls;
using PhantomGuard.Guard;
using static PhantomGuard.Desktop.Ui;
using LogItem=PhantomGuard.Guard.Entry;

namespace PhantomGuard.Desktop;

internal sealed partial class MainWindow
{
    const int PageLength=50;
    internal void OpenAlerts()
    {
        try {filter=session.Events.Summary().Pending>0?"Review":"Alerts";}
        catch(IOException){filter="Review";}
        search="";
        Navigate(PageKind.Activity);
    }

    void RefreshBell()
    {
        try
        {
            var alerts=session.Events.Summary();
            unread.Visibility=alerts.Pending>0?Visibility.Visible:Visibility.Collapsed;
            unread.Fill=Paint(alerts.Urgent>0?Rose:Amber);
        }
        catch(IOException){unread.Visibility=Visibility.Visible;unread.Fill=Paint(Amber);}
    }
    int historyOffset;
    TextBox? searchBox;
    internal void FindActivity()
    {
        if(!CanNavigate)return;
        if(current!=PageKind.Activity)OpenHistory("All");
        scroll.ScrollToTop();
        var target=searchBox;
        if(target==null)return;
        Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Input,new Action(()=>{
            if(!closed&&CanNavigate&&searchBox==target){target.Focus();target.SelectAll();}
        }));
    }
    List<TimelineItem>? cachedHistory;
    StackPanel? eventRows;
    ContentControl? reviewCaption;
    FrameworkElement Activity()
    {
        eventRows=Stack();
        reviewCaption=new ContentControl{HorizontalContentAlignment=HorizontalAlignment.Stretch};
        var find=new TextBox{
            Background=Paint(Dark),BorderThickness=new Thickness(0),Foreground=Paint(White),
            CaretBrush=Paint(White),FontSize=14,Text=search,Padding=new Thickness(6),
            VerticalContentAlignment=VerticalAlignment.Center,MaxLength=100
        };
        System.Windows.Automation.AutomationProperties.SetName(find,"Search events");
        searchBox=find;
        find.ToolTip="Search events   ·   Ctrl+F";
        var placeholder=Text("Search events",14,Quiet);
        placeholder.IsHitTestVisible=false;
        var field=new Grid();
        field.Children.Add(find);
        field.Children.Add(placeholder.Space(l:9));
        placeholder.Visibility=search.Length==0?Visibility.Visible:Visibility.Collapsed;
        find.TextChanged+=(_,_)=>{
            search=find.Text;historyOffset=0;
            placeholder.Visibility=search.Length==0?Visibility.Visible:Visibility.Collapsed;
            RefreshRows();
        };
        var tabs=new WrapPanel();
        var choices=new Dictionary<string,Button>();
        void SelectFilter(string value)
        {
            if(filter==value){scroll.ScrollToTop();return;}
            if(choices.TryGetValue(filter,out var previous))
            {
                previous.ClearValue(BackgroundProperty);
                previous.ClearValue(BorderBrushProperty);
            }
            filter=value;
            var selected=choices[value];
            selected.Background=Accent();
            selected.BorderBrush=Paint("#716283");
            historyOffset=0;
            RefreshRows();
            scroll.ScrollToTop();
            if(CanMove&&eventRows!=null)
            {
                Fade(eventRows,.32,1,190);
                Fade(selected,.65,1,150);
            }
        }
        foreach(string value in new[]{"All","Review","Downloads","Scans","Decoys","Windows","Alerts","Tests"})
        {
            var b=ActionButton(value,()=>SelectFilter(value),primary:filter==value);
            choices[value]=b;
            b.Padding=new Thickness(10,8,10,8);
            tabs.Children.Add(b.Space(r:6,b:6));
        }
        var lens=Glyph("search",Dim,18);
        var input=Card(Pair(lens.Space(l:9),field,true),3,Dark,Line,11);
        Nudge(input,lens,2);
        find.IsKeyboardFocusedChanged+=(_,_)=>input.BorderBrush=Paint(find.IsKeyboardFocused?Lavender:Line);
        input.MinWidth=176;
        var top=Pair(tabs,input,true);
        // Keep every filter and the search field reachable at narrow sizes.
        var content=Stack(top,reviewCaption.Space(2,13,0,13),Card(eventRows,13));
        if(session.Events.Temporary)content.Children.Insert(0,Text("Temporary activity only. Older history is unavailable. New events will be lost on quit. Check disk space and profile access, then restart.",14,Amber,false,true).Space(b:13));
        top.SizeChanged+=(_,e)=>{
            bool narrow=e.NewSize.Width<850;
            top.ColumnDefinitions[0].Width=narrow?new GridLength(1,GridUnitType.Star):GridLength.Auto;
            top.ColumnDefinitions[1].Width=narrow?new GridLength(185):new GridLength(1,GridUnitType.Star);
            input.VerticalAlignment=VerticalAlignment.Top;
        };
        RefreshRows();
        return content;
    }
    void RefreshRows()
    {
        if(current!=PageKind.Activity||eventRows==null||reviewCaption==null)return;
        // Keep only one page of WPF controls alive. The review queue includes
        // earlier sessions and never acknowledges an item on visibility alone.
        try {cachedHistory??=session.Events.Read(4000);}
        catch(IOException)
        {
            reviewCaption.Content=Text("Activity is temporarily unavailable. Check disk space and try again.",13,Amber,false,true);
            eventRows.Children.Clear();
            eventRows.Children.Add(ActionButton("Retry",RefreshRows,"refresh"));
            return;
        }
        bool searching=!string.IsNullOrWhiteSpace(search);
        bool Contains(string value)=>value.Contains(search,StringComparison.OrdinalIgnoreCase);
        var filtered=cachedHistory.Where(row=>{
            var e=row.Event;
            return filter switch {
                "Review"=>row.NeedsReview,
                "Alerts"=>e.Level!=Level.Info&&e.Report?.Outcome!=ScanOutcome.NoDetectionReported,
                "Decoys"=>e.Kind==Kind.Decoy,
                "Windows"=>e.Kind is Kind.SignIn or Kind.Defender||e is {Kind:Kind.System,Title:"Windows launch evidence"},
                "Downloads"=>e.Kind==Kind.Download,
                "Scans"=>e.Kind==Kind.Scan,
                "Tests"=>e.Kind==Kind.Test,
                _=>!row.RoutineDownload
            };
        }).Where(row=>{
            var e=row.Event;
            return !searching||Contains(e.Title)||Contains(e.Detail)||Contains(e.Kind.ToString())||
                ActivityNotice.For(e) is {} notice&&Contains(notice.Label)||
                e.Report?.LocalNote is {} note&&Contains(note)||
                e.Report?.Signature is {} signature&&Contains(signature)||
                e.Download?.Signature is {} signature2&&Contains(signature2)||
                e.Report?.Findings?.Any(f=>f?.Name!=null&&Contains(f.Name)||f?.Action!=null&&Contains(f.Action))==true;
        }).ToList();
        if(filter=="Review")filtered=filtered.OrderByDescending(row=>row.Event.Level)
            .ThenByDescending(row=>ActivityNotice.Confirmed(row.Event))
            .ThenBy(row=>ActivityNotice.Group(row.Event),StringComparer.Ordinal).ToList();
        var count=cachedHistory.Count(r=>r.NeedsReview);
        var caption=Text(filter=="Review"?"Marking an alert reviewed keeps its history and any quarantine.":
            filter=="All"?"Routine checks appear in Downloads.   /   "+count+" awaiting review":
            "Local history   /   "+P.Days+" days   /   "+count+" awaiting review",13,Dim,false,true);
        if(filter=="Review"&&count>0&&!searching)
        {
            long cutoff=cachedHistory.Max(i=>i.Number);
            reviewCaption.Content=Pair(caption.Space(r:10),ActionButton("Mark all reviewed",()=>
                Modal("Review all "+count+" alerts?","This clears the current review list. New alerts will stay visible. Your files, protection settings and history are unchanged.",
                    null,"Mark reviewed",()=>Acknowledge(cutoff,true),"Cancel"),bare:true,color:Lavender));
        }
        else reviewCaption.Content=caption;
        historyOffset=Math.Clamp(historyOffset,0,Math.Max(0,filtered.Count-1)/PageLength*PageLength);
        eventRows.Children.Clear();
        if(filtered.Count==0)
            eventRows.Children.Add(filter=="Review"&&!searching?
                Setting("check","No alerts awaiting review","Quarantined files stay isolated until you restore or delete them.",
                    ActionButton("Quarantine",()=>Navigate(PageKind.Quarantine)),Mint):
                Setting("history","No matching events","Try another filter or run a protection test.",ActionButton("Test protection",SelfTest)));
        if(filtered.Count>PageLength)
        {
            void Go(int delta)
            {
                historyOffset+=delta;
                RefreshRows();
                scroll.ScrollToTop();
            }
            var back=ActionButton("Previous",()=>Go(-PageLength),bare:true,color:Lavender);
            var next=ActionButton("Next",()=>Go(PageLength),bare:true,color:Lavender);
            back.IsEnabled=historyOffset>0;
            next.IsEnabled=historyOffset+PageLength<filtered.Count;
            var label=Text($"{historyOffset+1}–{Math.Min(historyOffset+PageLength,filtered.Count)} of {filtered.Count}",13,Dim);
            eventRows.Children.Add(Pair(label,Row(back,next)).Space(12,0,3,7));
            eventRows.Children.Add(Rule());
        }
        string? previousGroup=null;
        foreach(var row in filtered.Skip(historyOffset).Take(PageLength))
        {
            var item=row.Event;
            if(filter=="Review")
            {
                string group=item.Level+"   /   "+ActivityNotice.Group(item);
                if(group!=previousGroup)eventRows.Children.Add(Text(group,13,Lavender,true,true).Space(12,10,12,4));
                previousGroup=group;
            }
            var (key,tone)=Symbol(item);
            string? name=item.Report?.FileName??item.Download?.Name;
            var title=Text(name==null?item.Title:item.Title+"   /   "+name,14,White,true,true);
            string source=item.Kind==Kind.SignIn?"Sign-in":item.Kind.ToString();
            var notice=ActivityNotice.For(item);
            var moment=Text((notice!=null&&notice.Label!=item.Title?notice.Label+"   /   ":"")+
                item.When.LocalDateTime.ToString("MMM d, yyyy   •   HH:mm:ss")+"   /   "+source+
                (row.NeedsReview?"   /   Pending":""),12,Quiet,false,true);
            string badge=row.NeedsReview?item.Level.ToString():item.Level==Level.Info||item.Report?.Outcome==ScanOutcome.NoDetectionReported?"Info":"Seen";
            var chevron=Glyph("right",Quiet,16);
            var content=Pair(Pair(Token(key,tone).Space(r:14),Stack(title,moment.Space(t:5)),true),
                Row(Badge(badge,tone),chevron.Space(l:15)).Space(l:8));
            var button=Clickable(content,item.Title,()=>Detail(row),true);
            System.Windows.Automation.AutomationProperties.SetHelpText(button,title.Text+"   /   "+moment.Text);
            Nudge(button,chevron,3);
            button.HorizontalContentAlignment=HorizontalAlignment.Stretch;
            button.Padding=new Thickness(12,13,12,13);
            eventRows.Children.Add(button);
        }
    }

    void Acknowledge(long number,bool all=false)
    {
        try
        {
            if(all)session.Events.ReviewThrough(number);
            else session.Events.MarkReviewed(number);
            cachedHistory=null;
            Dismiss();
            RefreshBell();
            if(current==PageKind.Activity)RefreshRows();
            else if(current==PageKind.Overview)RefreshOverview();
            Toast(all?"Alerts marked reviewed":"Marked reviewed");
        }
        catch(Exception ex){Fail(ex);}
    }

    Button ReviewButton(TimelineItem row)=>ActionButton("Mark reviewed",()=>Acknowledge(row.Number),"check",bare:true,color:Lavender);

    FrameworkElement IncidentSteps()=>Card(Stack(Text("Urgent · what to do now",15,Rose,true,true),
        Text(ActivityNotice.Incident,14,White,false,true).Space(t:7),
        ActionButton("Windows Security",OpenSecurity,"up",bare:true,color:Lavender).Space(t:8)),15,Dark).Space(t:10);

    void Detail(TimelineItem row)
    {
        var log=row.Event;
        if(log.Kind==Kind.Scan&&log.Report!=null){ShowScan(log.Report,false,row);return;}
        var (_,tone)=Symbol(log);
        var body=Stack(
            Row(Badge(log.Level.ToString(),tone),Text(log.When.LocalDateTime.ToString("g"),13,Dim).Space(l:10)));
        string explanation=log.Detail;
        string? link=null;
        Action? action=null;
        if(log.Download is {} review)
        {
            explanation="";
            var notice=ActivityNotice.Download(review);
            body.Children.Add(Card(Stack(Text(notice.Label,15,tone,true,true),
                Text(review.Name,15,White,true,true).Space(t:5),
                Text(review.Reason,14,Dim,false,true).Space(t:8),
                Text(notice.Next,14,tone,true,true).Space(t:10)),15,Dark).Space(t:14));
            if(ActivityNotice.Confirmed(log))body.Children.Add(IncidentSteps());
            body.Children.Add(StatusRow("Source",review.CatchUp?"Catch-up":"Live download",White));
            body.Children.Add(StatusRow("Windows AMSI",review.Provider,White));
            if(review.Signature!=null)body.Children.Add(StatusRow("Signature",review.Signature,White));
            if(review.Bytes!=null)body.Children.Add(StatusRow("File size",ScanReport.FormatSize(review.Bytes),White));
            if(review.ElapsedMs>0)body.Children.Add(StatusRow("Check duration",review.ElapsedMs+" ms",White));
            if(review.Result==DownloadResult.WindowsBlock)
            {
                link="Windows Security";action=OpenSecurity;
            }
            else if(review.Result is DownloadResult.Held or DownloadResult.HoldFailed)
            {
                link="View quarantine";action=()=>Navigate(PageKind.Quarantine);
            }
            else if(session.RecentSelection(log) is {} selected)
            {
                link="Quarantine this file";action=()=>ConfirmIsolation(selected,()=>Detail(row));
                body.Children.Add(ActionButton("Quick check again",()=>RunFileCheck(selected.File,true,selected),"scan",bare:true,color:Lavender));
            }
            else
            {
                link="Scan a file";action=ScanFile;
                body.Children.Add(Text("Select the file again for a fresh scan. This saved report describes the earlier check.",13,Dim,false,true));
            }
        }
        else if(log.Kind==Kind.System&&ActivityNotice.For(log) is {} launch)
        {
            body.Children.Add(Text(launch.Label,15,tone,true,true).Space(t:12));
            body.Children.Add(Text(launch.Next,14,White,false,true).Space(t:6));
            link="Windows Security";action=OpenSecurity;
        }
        else if(log.Kind==Kind.Scan)
        {
            link="Scan a file";action=ScanFile;
        }
        else if(log.Kind==Kind.Vault)
        {
            link="View quarantine";action=()=>Navigate(PageKind.Quarantine);
        }
        else if(log.Kind is Kind.Defender or Kind.SignIn)
        {
            link=log.Kind==Kind.Defender?"Windows Security":"View protection";
            action=log.Kind==Kind.Defender?OpenSecurity:()=>Navigate(PageKind.Protection);
        }
        else if(log.Kind==Kind.Download)
        {
            link="Download options";action=()=>DownloadOptions(P);
        }
        else if(log.Kind is Kind.Decoy or Kind.System or Kind.Test)
        {
            link="View protection";action=()=>Navigate(PageKind.Protection);
        }
        if(row.NeedsReview)body.Children.Add(ReviewButton(row).Space(t:10));
        Modal(log.Title,explanation,body,link,action);
    }

    FrameworkElement NetworkPage()
    {
        var list=Stack();
        var caption=Text("Local snapshot only. No lookups or saved endpoints.",13,Dim,false,true);
        var section=Stack(Pair(Stack(Text("Established TCP connections",17,White,true),caption.Space(t:5)),
            ActionButton("Refresh",()=>Render(false),"refresh")),Rule().Space(0,18,0,8),list);
        list.Children.Add(Text("Reading the local connection table…",14,Dim).Space(t:12));
        int token=refreshToken;
        Load();
        return Stack(Card(section),Text("Shows accessible apps in this Windows session. Local means loopback. Other includes LAN and internet traffic. Counts can change as apps open or close connections.",13,Dim,false,true).Space(3,14,3,10));
        async void Load()
        {
            try
            {
                var entries=await Task.Run(Connections.Snapshot);
                if(token!=refreshToken||closed)return;
                list.Children.Clear();
                caption.Text=$"{entries.Length} apps   /   {DateTime.Now:HH:mm:ss}   /   No saved endpoints";
                if(entries.Length==0)list.Children.Add(Text("No established TCP connections are visible.",14,Dim).Space(t:17));
                foreach(var item in entries)
                    list.Children.Add(Pair(Pair(Token("net",Blue,33).Space(r:12),Text(item.App,14,White,true,true),true),
                        Row(Badge(item.Local+" local",Dim),Badge(item.Other+" other",Blue).Space(l:9))).Space(t:8,b:8));
            }
            catch(Exception){list.Children.Clear();list.Children.Add(Text("Snapshot unavailable. Try again later.",14,Amber));}
        }
    }

    FrameworkElement Quarantine()
    {
        var items=session.Vault.Items();
        var list=Stack(Pair(TitlePair("Isolated downloads","Encrypted for your Windows account. Files stay here until you act.").Space(r:12),
            ActionButton("Isolate a file",SelectForVault,"plus",true)),Rule().Space(t:17,b:6));
        if(items.Count==0)
        {
            var empty=Stack(Token("lock",Lavender,53),Text("Quarantine is empty",19,White,true).Space(t:16),
                Text("Choose one file from your local Downloads folder.",14,Dim).Space(t:5));
            foreach(FrameworkElement element in empty.Children)element.HorizontalAlignment=HorizontalAlignment.Center;
            list.Children.Add(empty.Space(t:53,b:59));
        }
        foreach(var item in items)
        {
            var buttons=Row();
            if(item.IsReadable)
            {
                buttons.Children.Add(ActionButton("Restore",()=>Resolve(item,true)));
                buttons.Children.Add(ActionButton("Delete",()=>Resolve(item,false),bare:true,color:Rose).Space(l:8));
            }
            else buttons.Children.Add(Badge("Needs review",Amber));
            list.Children.Add(Setting("lock",item.Name,item.IsReadable?$"{item.When.LocalDateTime:g}   /   {item.Size:N0} bytes"+
                (item.MatchCopies?"   /   Matches copies":""):"Preserved. Check the original Windows account.",buttons));
        }
        var note=Text("Regular downloads up to 32 MiB. New manual holds are used to recognize exact copies until you restore or delete the original hold. Enable Auto quarantine in Protection to isolate matching new downloads. Running apps are unaffected.",13,Dim,false,true);
        return Stack(Card(list,22),note.Space(3,15,3,0),ActionButton("Open Windows Security",OpenSecurity,"up",bare:true,color:Lavender).Space(t:12));
    }
    void SelectForVault()
    {
        var picker=new Microsoft.Win32.OpenFileDialog{Title="Choose one download to isolate",InitialDirectory=Vault.Inbox,
            DereferenceLinks=false,CheckFileExists=true};
        if(picker.ShowDialog(this)!=true)return;
        try
        {
            ConfirmIsolation(Vault.Inspect(picker.FileName));
        }
        catch(Exception ex){Fail(ex);}
    }
    void ConfirmIsolation(Candidate c,Action? back=null)
    {
            Modal("Move this file into quarantine?","PhantomGuard verifies an encrypted copy before removing the original. This account can restore it. While held, exact copies can trigger Auto quarantine. Running apps are unaffected.",
                Card(TitlePair(DownloadReport.Display(Path.GetFileName(c.File)),DownloadReport.Display(c.File,1024)+"   /   "+c.Size.ToString("N0")+" bytes"),13,Dark),"Isolate file",()=>
                Work("Verifying encrypted copy",()=>Task.Run(()=>session.Vault.Isolate(c)),()=>{
                    session.Log(Kind.Vault,Level.Info,"Download isolated","One user-selected download moved into local quarantine.");
                    Render(false);Toast("Download isolated");
                }),"Cancel",onCancel:back);
    }
    void Resolve(Held item,bool restore)
    {
        Modal(restore?"Restore this download?":"Permanently delete this item?",
            restore?"The original location must be empty. Treat restored files as untrusted. Nothing will run automatically.":
            "This removes the encrypted copy permanently. You cannot undo this.",
            Card(Text(item.Name,15,White,true,true),14,Dark),restore?"Restore":"Delete permanently",()=>
            Work(restore?"Restoring file":"Removing selected item",()=>Task.Run(()=>session.Vault.Resolve(item,restore)),()=>{
                string title=restore?"Download restored":"Quarantined file deleted";
                session.Log(Kind.Vault,Level.Info,title,"Manual action confirmed by the user.");
                Render(false);Toast(title);
            }),"Cancel",true);
    }
}
