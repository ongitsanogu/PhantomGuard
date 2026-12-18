// SPDX-License-Identifier: GPL-3.0-only
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shell;
using System.Windows.Threading;
using PhantomGuard.Guard;
using static PhantomGuard.Desktop.Ui;
using LogItem=PhantomGuard.Guard.Entry;

namespace PhantomGuard.Desktop;

internal enum PageKind { Overview, Protection, Activity, Quarantine, Connections, Settings }
internal sealed partial class MainWindow:Window
{
    readonly GuardSession session;
    readonly Action trayChanged,quit;
    readonly Grid shell=new(),workspace=new();
    readonly ContentControl page=new(){HorizontalContentAlignment=HorizontalAlignment.Stretch,VerticalContentAlignment=VerticalAlignment.Top,VerticalAlignment=VerticalAlignment.Top};
    readonly ScrollViewer scroll=new(){HorizontalScrollBarVisibility=ScrollBarVisibility.Disabled,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};
    readonly TextBlock heading=Text("Overview",24,White,true);
    readonly StackPanel menu=new();
    readonly Border overlay=new(){Background=Paint("#C9000000"),Visibility=Visibility.Collapsed};
    readonly Border toast=new(){Visibility=Visibility.Collapsed,HorizontalAlignment=HorizontalAlignment.Center,
        VerticalAlignment=VerticalAlignment.Bottom,Margin=new Thickness(10,0,10,26),MaxWidth=560};
    readonly DispatcherTimer toastTimer=new(){Interval=TimeSpan.FromSeconds(4)};
    readonly DispatcherTimer updateTimer=new(){Interval=TimeSpan.FromMilliseconds(850)};
    readonly Button max;
    readonly System.Windows.Shapes.Ellipse unread=new(){Fill=Paint(Mint),Width=7,Height=7,
        VerticalAlignment=VerticalAlignment.Top,HorizontalAlignment=HorizontalAlignment.Right,
        Margin=new Thickness(0,7,9,0),Visibility=Visibility.Collapsed,IsHitTestVisible=false};
    readonly Dictionary<PageKind,Button> nav=new();
    readonly Ambience railLight=new(true);
    readonly List<ScaleTransform> waves=new();
    Ambience? aura;
    WorkDial? progress;
    readonly List<Action<bool>> accents=new();
    bool effects,railPlaying;
    bool compactNav;
    Wisp? wisp;
    PageKind current;
    bool closed,working,dirty;
    string? dialogTitle;
    Action? dialogCancel;
    ScrollViewer? dialogView;
    WeakReference<UIElement>? returnFocus;
    Preference? renderedSettings;
    string filter="All",search="";
    int refreshToken;
    public bool Busy=>working;
    internal bool CanNavigate=>!working&&overlay.Visibility!=Visibility.Visible;
    Preference P=>session.Settings;
    internal bool Motion=>P.Motion;
    bool CanMove=>Motion && IsVisible && WindowState!=WindowState.Minimized;
    public MainWindow(GuardSession runtime,Action changed,Action exit)
    {
        session=runtime;trayChanged=changed;quit=exit;
        Title="PhantomGuard";WindowStartupLocation=WindowStartupLocation.CenterScreen;
        Width=Math.Min(1192,SystemParameters.WorkArea.Width);
        Height=Math.Min(803,SystemParameters.WorkArea.Height);
        MinWidth=Math.Min(780,SystemParameters.WorkArea.Width);MinHeight=Math.Min(462,SystemParameters.WorkArea.Height);
        Background=Paint(Dark);
        UseLayoutRounding=true;
        FontFamily=new FontFamily("Segoe UI Variable Text, Segoe UI");FontSize=14;
        Foreground=Paint(White);
        TextOptions.SetTextFormattingMode(this,TextFormattingMode.Display);
        WindowChrome.SetWindowChrome(this,new WindowChrome {CaptionHeight=57,ResizeBorderThickness=new Thickness(6),
            GlassFrameThickness=new Thickness(0),CornerRadius=new CornerRadius(0),UseAeroCaptionButtons=false});
        Content=shell;shell.Background=Paint(Dark);
        shell.Children.Add(workspace);
        workspace.ColumnDefinitions.Add(new ColumnDefinition{Width=new GridLength(211)});
        workspace.ColumnDefinitions.Add(new ColumnDefinition());
        BuildMenu();
        var body=new DockPanel();
        Grid.SetColumn(body,1);workspace.Children.Add(body);
        var bell=new Grid();
        bell.Children.Add(Small("bell","Review alerts",OpenAlerts,Dim,20));
        bell.Children.Add(unread);
        max=Small("max","Maximize or restore",()=>WindowState=WindowState==WindowState.Maximized?WindowState.Normal:WindowState.Maximized,Dim,16);
        var controls=Row(bell,new Border{Background=Paint(Line),Width=1,Height=19}.Space(10,0,11),
            Small("min","Minimize",()=>WindowState=WindowState.Minimized,Dim,17),max,
            Small("close","Close window",Close,Dim,18));
        WindowChrome.SetIsHitTestVisibleInChrome(controls,true);
        var top=Pair(heading,controls);
        top.Height=74;top.Margin=new Thickness(31,0,19,0);
        DockPanel.SetDock(top,Dock.Top);body.Children.Add(top);
        scroll.Content=page;page.Margin=new Thickness(30,0,30,24);
        var viewport=new Grid{ClipToBounds=true};
        viewport.Children.Add(outgoing);
        viewport.Children.Add(scroll);
        body.Children.Add(viewport);
        shell.Children.Add(toast);
        shell.Children.Add(overlay);
        EnableFileDrop();
        WindowChrome.SetIsHitTestVisibleInChrome(overlay,true);
        KeyboardNavigation.SetTabNavigation(overlay,KeyboardNavigationMode.Cycle);
        StateChanged+=(_,_)=>{
            bool full=WindowState==WindowState.Maximized;
            max.Content=Glyph(full?"restore":"max",Dim,16);
            shell.Margin=new Thickness(full?SystemParameters.WindowResizeBorderThickness.Left+4:0);
            MotionState();
        };
        Activated+=(_,_)=>MotionState();
        Deactivated+=(_,_)=>MotionState();
        IsVisibleChanged+=(_,_)=>MotionState();
        toastTimer.Tick+=(_,_)=>{toastTimer.Stop();toast.Visibility=Visibility.Collapsed;};
        updateTimer.Tick+=(_,_)=>{
            updateTimer.Stop();
            if(dirty&&overlay.Visibility!=Visibility.Visible&&!working && !closed && IsVisible && WindowState!=WindowState.Minimized)
            {
                dirty=false;
                RefreshBell();
                if(current==PageKind.Activity)RefreshRows();
                if(current==PageKind.Overview)
                {
                    if(wisp?.Resting!=(P.Configured&&!P.Active))Render(false);
                    else RefreshOverview();
                }
                if(current is PageKind.Protection or PageKind.Quarantine||
                    current==PageKind.Settings&&P!=renderedSettings)Render(false);
            }
        };
        Closing+=(_,e)=>{if(working){e.Cancel=true;return;}};
        Closed+=(_,_)=>{
            closed=true;refreshToken++;toastTimer.Stop();updateTimer.Stop();MotionState();
        };
        PreviewKeyDown+=(_,e)=>{
            if(e.Key==Key.Escape && !working && overlay.Visibility==Visibility.Visible){CancelDialog();e.Handled=true;}
            if(Keyboard.Modifiers!=ModifierKeys.Control||!CanNavigate||e.IsRepeat)return;
            if(e.Key==Key.O){e.Handled=true;ScanFile();}
            if(e.Key==Key.F){e.Handled=true;FindActivity();}
        };
        Navigate(PageKind.Overview,false);
    }

    void EnableFileDrop()
    {
        var cue=Card(Pair(Token("scan",Lavender,44).Space(r:15),
            TitlePair("Drop one file to scan","Review the file before starting. Nothing will run."),true),22,PanelColor,"#8D7BA7",16);
        cue.HorizontalAlignment=HorizontalAlignment.Center;
        cue.VerticalAlignment=VerticalAlignment.Center;
        var hint=new Border{Background=Paint("#D4000000"),Child=cue,IsHitTestVisible=false,Visibility=Visibility.Collapsed};
        shell.Children.Add(hint);
        shell.AllowDrop=true;
        bool Accept(DragEventArgs e)
        {
            if(!CanNavigate||!e.AllowedEffects.HasFlag(DragDropEffects.Copy))return false;
            try {return e.Data.GetDataPresent(DataFormats.FileDrop,false);}
            catch(Exception){return false;}
        }
        shell.PreviewDragOver+=(_,e)=>{
            bool accepted=Accept(e);
            hint.Visibility=accepted?Visibility.Visible:Visibility.Collapsed;
            e.Effects=accepted?DragDropEffects.Copy:DragDropEffects.None;
            e.Handled=true;
        };
        shell.PreviewDragLeave+=(_,_)=>hint.Visibility=Visibility.Collapsed;
        shell.PreviewDrop+=(_,e)=>{
            hint.Visibility=Visibility.Collapsed;
            e.Handled=true;
            e.Effects=DragDropEffects.None;
            try
            {
                if(!Accept(e))return;
                if(e.Data.GetData(DataFormats.FileDrop,false) is string[] files&&files is [string path])
                {
                    e.Effects=DragDropEffects.Copy;
                    OfferScan(path);
                }
                else Toast("Drop one local file at a time.",Amber);
            }
            catch(Exception){Toast("Couldn’t read this selection. Choose a local file instead.",Amber);}
        };
    }

    void BuildMenu()
    {
        var side=new DockPanel();
        var layers=new Grid();
        railLight.VerticalAlignment=VerticalAlignment.Bottom;
        railLight.Height=165;
        railLight.Margin=new Thickness(0,0,0,12);
        layers.Children.Add(railLight);
        layers.Children.Add(side);
        var markers=new Canvas{IsHitTestVisible=false};
        markers.Children.Add(new Border{Width=3,Height=19,Background=Paint(Lavender),
            CornerRadius=new CornerRadius(1.5),RenderTransform=selection});
        layers.Children.Add(markers);
        markers.SizeChanged+=(_,_)=>PlaceSelection(false);
        var rail=new Border{Child=layers,Background=Paint(Dark),BorderThickness=new Thickness(0,0,1,0),BorderBrush=Paint("#1E1E21")};
        workspace.Children.Add(rail);
        var brand=Row(new Image{Source=(ImageSource)FindResource("Mark"),Width=34,Height=38},
            Text("Phantom",18,White,true).Space(8,0),Text("Guard",18,Lavender,true));
        brand.Height=74;brand.Margin=new Thickness(18,0,0,0);
        DockPanel.SetDock(brand,Dock.Top);side.Children.Add(brand);
        var spectrum=Row();
        foreach(double height in new double[]{5,9,16,10,7,13,6})
        {
            var pulse=new ScaleTransform();
            waves.Add(pulse);
            spectrum.Children.Add(new Border{Background=Paint(Lavender),Opacity=.77,Width=2,Height=height,
                CornerRadius=new CornerRadius(1),RenderTransformOrigin=new Point(.5,.5),RenderTransform=pulse}.Space(r:2));
        }
        var help=BareLink("Help & about","help",About);
        var local=Text("On this PC",12,Dim).Space(l:7);
        var version=Text("v"+GuardSession.Version,12,Quiet);
        var privacy=Clickable(Row(spectrum,local),"How local privacy works",PrivacyInfo,true);
        privacy.Padding=new Thickness(0,2,0,2);
        privacy.HorizontalAlignment=HorizontalAlignment.Left;
        privacy.ToolTip="Where your data goes";
        var divider=Rule().Space(6,14,6,14);
        var footer=Stack(MenuButton(PageKind.Settings,"settings"),help,divider,
            Pair(privacy,version).Space(8,3,8,2));
        footer.Margin=new Thickness(14,0,14,20);
        DockPanel.SetDock(footer,Dock.Bottom);side.Children.Add(footer);
        menu.VerticalAlignment=VerticalAlignment.Top;
        menu.Margin=new Thickness(14,17,14,12);
        menu.Children.Add(MenuButton(PageKind.Overview,"grid"));
        menu.Children.Add(MenuButton(PageKind.Protection,"shield"));
        menu.Children.Add(MenuButton(PageKind.Activity,"pulse"));
        menu.Children.Add(MenuButton(PageKind.Quarantine,"box"));
        menu.Children.Add(MenuButton(PageKind.Connections,"net"));
        side.Children.Add(menu);
        bool low=false;
        workspace.SizeChanged+=(_,e)=>{
            bool narrow=e.NewSize.Width<935;
            bool shortWindow=e.NewSize.Height<550;
            if(narrow!=compactNav)
            {
                compactNav=narrow;
                workspace.ColumnDefinitions[0].Width=new GridLength(narrow?78:211);
                var shown=narrow?Visibility.Collapsed:Visibility.Visible;
                brand.Children[1].Visibility=brand.Children[2].Visibility=local.Visibility=version.Visibility=shown;
                brand.Margin=new Thickness(narrow?22:18,0,0,0);
                help.Content=narrow?Glyph("help",Quiet,20):Row(Glyph("help",Quiet,20),Text("Help & about",14,Dim).Space(l:13));
                foreach(var link in nav.Values.Append(help))
                {
                    link.ToolTip=narrow?System.Windows.Automation.AutomationProperties.GetName(link):null;
                    link.Padding=narrow?new Thickness(0):new Thickness(15,0,12,0);
                    link.HorizontalContentAlignment=narrow?HorizontalAlignment.Center:HorizontalAlignment.Left;
                }
                UpdateNavigation();
            }
            if(shortWindow!=low)
            {
                low=shortWindow;
                brand.Height=low?56:74;
                menu.Margin=low?new Thickness(14,4,14,4):new Thickness(14,17,14,12);
                footer.Margin=new Thickness(14,0,14,low?8:20);
                divider.Margin=low?new Thickness(6,5,6,5):new Thickness(6,14,6,14);
                foreach(var link in nav.Values.Append(help))link.Height=low?37:45;
            }
        };
    }

    Button BareLink(string caption,string glyph,Action press)
    {
        var b=Clickable(Row(Glyph(glyph,Quiet,20),Text(caption,14,Dim).Space(l:13)),caption,press,true);
        b.HorizontalContentAlignment=HorizontalAlignment.Left;
        b.Height=45;b.Padding=new Thickness(15,0,12,0);
        return b.Space(0,0,0,5);
    }
    Button MenuButton(PageKind kind,string glyph)
    {
        var b=BareLink(kind.ToString(),glyph,()=>{filter="All";search="";Navigate(kind);});
        nav[kind]=b;b.Tag=glyph;
        return b;
    }
    internal void Navigate(PageKind kind,bool animate=true)
    {
        if(working)return;
        Dismiss();
        historyOffset=0;
        searchBox=null;reviewCaption=null;
        eventRows=null;
        cachedHistory=null;
        int direction=kind.CompareTo(current);
        bool transition=animate&&direction!=0&&CanMove&&IsLoaded;
        PrepareTransition(transition);
        current=kind;
        heading.Text=kind.ToString();
        UpdateNavigation();
        PlaceSelection(transition);
        RefreshBell();
        Render(false);
        scroll.ScrollToTop();
        if(transition)RevealPage(direction);
    }

    void UpdateNavigation()
    {
        foreach(var (id,button) in nav)
        {
            bool active=id==current;
            button.Background=active?SelectionFill:Paint(Clear);
            button.BorderBrush=Paint(active?"#393143":Clear);
            button.BorderThickness=new Thickness(1);
            var icon=Glyph((string)button.Tag,active?Lavender:Dim,20);
            button.Content=compactNav?icon:Row(icon,
                Text(id.ToString(),14,active?"#F0ECF8":Dim,active).Space(l:13));
        }
    }

    void Render(bool animate=true)
    {
        if(closed)return;
        wisp?.Animate(false);wisp=null;
        aura?.Play(false);aura=null;
        foreach(var play in accents)play(false);
        accents.Clear();effects=false;dirty=false;
        refreshToken++;
        renderedSettings=P;
        try
        {
            page.Content=current switch
            {
                PageKind.Overview=>Overview(),
                PageKind.Protection=>Protection(),
                PageKind.Activity=>Activity(),
                PageKind.Quarantine=>Quarantine(),
                PageKind.Connections=>NetworkPage(),
                _=>SettingsPage()
            };
            if(animate&&CanMove&&IsLoaded)Enter(page);
            MotionState();
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or InvalidDataException)
        {page.Content=Card(TitlePair("Couldn’t load this view",ex.Message));}
    }

    void MotionState()
    {
        bool visible=CanMove&&!closed;
        if(!visible)StopTransition();
        progress?.Play(visible&&working);
        UpdateDiagnosticsState();
        railLight.Play(visible);
        if(railPlaying!=visible)
        {
            railPlaying=visible;
            for(int i=0;i<waves.Count;i++)
                Ambience.Loop(waves[i],ScaleTransform.ScaleYProperty,.35,1.14,.75+.08*i,visible,-.39*i);
        }
        bool on=visible && current==PageKind.Overview;
        wisp?.Animate(on);
        aura?.Play(on);
        if(effects!=on)
        {
            effects=on;
            foreach(var play in accents)play(on);
        }
        if(IsVisible&&dirty&&!closed&&!updateTimer.IsEnabled)updateTimer.Start();
    }

    public void Receive(LogItem e)
    {
        cachedHistory=null;
        StatusChanged();
    }
    public void StatusChanged(){dirty=true;if(!closed&&!updateTimer.IsEnabled)updateTimer.Start();}

    static string FocusKey(Button button)
    {
        string name=AutomationProperties.GetName(button);
        if(name.EndsWith(" on",StringComparison.Ordinal))return name[..^3];
        if(name.EndsWith(" off",StringComparison.Ordinal))return name[..^4];
        return name;
    }
    static Button? FocusTarget(DependencyObject parent,string key)
    {
        if(parent is Button {IsEnabled:true} button&&FocusKey(button)==key)return button;
        for(int i=0;i<VisualTreeHelper.GetChildrenCount(parent);i++)
            if(FocusTarget(VisualTreeHelper.GetChild(parent,i),key) is {} target)return target;
        return null;
    }

    void Toast(string message,string tone=Mint)
    {
        if(closed)return;
        toast.Child=Card(Pair(Glyph("spark",tone,19).Space(r:10),Text(message,14,White,true,true),true),14,PanelColor,"#39343F",13);
        toast.Visibility=Visibility.Visible;
        toastTimer.Stop();toastTimer.Start();
        if(Motion)Enter(toast);
    }

    void Modal(string title,string description,UIElement? extra=null,string? accept=null,Action? action=null,
        string cancel="Close",bool danger=false,Action? onCancel=null)
    {
        dialogCancel=onCancel;
        var stack=new StackPanel();
        var layout=new DockPanel();
        progress?.Play(false);
        progress=working?new WorkDial():null;
        var heading=Text(title,23,White,true,true);
        FrameworkElement head=progress==null?heading:Pair(progress.Space(r:15),heading,true);
        DockPanel.SetDock(head,Dock.Top);
        layout.Children.Add(head);
        if(description.Length>0)stack.Children.Add(Text(description,14,Dim,false,true).Space(t:9));
        if(extra!=null)stack.Children.Add(new Border{Child=extra}.Space(t:17));
        var buttons=Row();
        buttons.HorizontalAlignment=HorizontalAlignment.Right;
        Button? dismiss=null;
        if(!working)
        {
            dismiss=ActionButton(cancel,CancelDialog);
            buttons.Children.Add(dismiss);
        }
        if(action!=null&&accept!=null)
        {
            var send=ActionButton(accept,action,primary:true);
            if(danger){send.Background=Paint("#A03F57");send.BorderBrush=Paint("#C95572");}
            buttons.Children.Add(send.Space(l:10));
        }
        if(buttons.Children.Count>0)
        {
            DockPanel.SetDock(buttons,Dock.Bottom);
            layout.Children.Add(buttons.Space(t:20));
        }
        var view=new ScrollViewer{Content=stack,VerticalScrollBarVisibility=ScrollBarVisibility.Auto,HorizontalScrollBarVisibility=ScrollBarVisibility.Disabled};
        layout.Children.Add(view);
        var card=Card(layout,26,PanelColor,"#38353E",20);
        card.MaxWidth=520;card.HorizontalAlignment=HorizontalAlignment.Center;card.VerticalAlignment=VerticalAlignment.Center;
        card.Margin=new Thickness(32);
        card.Width=Math.Min(520,Math.Max(400,shell.ActualWidth-80));
        System.Windows.Automation.AutomationProperties.SetName(card,title);
        bool entering=overlay.Visibility!=Visibility.Visible;
        if(entering&&Keyboard.FocusedElement is UIElement focused)returnFocus=new(focused);
        string? prior=!entering&&dialogTitle==title&&Keyboard.FocusedElement is Button button?FocusKey(button):null;
        var offset=!entering&&dialogTitle==title?dialogView?.VerticalOffset:0;
        dialogTitle=title;dialogView=view;
        overlay.Child=card;
        overlay.Visibility=Visibility.Visible;toast.Visibility=Visibility.Collapsed;
        workspace.IsEnabled=false;
        MotionState();
        if(CanMove&&entering&&IsLoaded)
        {
            Fade(overlay,0,1,145);
            Enter(card);
        }
        if(dismiss!=null)dismiss.Focus();
        if(offset>0)view.ScrollToVerticalOffset(offset.Value);
        if(!string.IsNullOrEmpty(prior))Dispatcher.BeginInvoke(DispatcherPriority.Loaded,new Action(()=>{
            if(!closed&&view==dialogView)FocusTarget(view,prior)?.Focus();
        }));
    }

    void CancelDialog()
    {
        if(dialogCancel is {} cancel)cancel();
        else Dismiss();
    }

    void Dismiss()
    {
        if(working)return;
        progress?.Play(false);
        progress=null;
        dialogTitle=null;dialogView=null;dialogCancel=null;
        overlay.BeginAnimation(OpacityProperty,null);
        overlay.Child=null;overlay.Visibility=Visibility.Collapsed;workspace.IsEnabled=true;MotionState();
        if(!closed&&returnFocus?.TryGetTarget(out var focus)==true&&focus.IsVisible&&focus.IsEnabled)focus.Focus();
        returnFocus=null;
        if(dirty)StatusChanged();
    }
    void Fail(Exception ex)
    {
        string note=ex switch {
            System.ComponentModel.Win32Exception {NativeErrorCode:1223}=>"Windows cancelled the request.",
            UnauthorizedAccessException=>"Access denied. Choose a regular local file or review permissions.",
            System.Security.Cryptography.CryptographicException=>"Could not verify this item under the current Windows account.",
            _=>ex.Message
        };
        Modal("Action incomplete",note);
    }
    async void Work(string title,Func<Task> task,Action? success=null)
    {
        if(working)return;
        working=true;
        Modal(title,"Please keep this window open until the operation finishes.");
        try
        {
            await task();
            working=false;
            Dismiss();
            if(!closed)success?.Invoke();
        }
        catch(Exception ex){working=false;Dismiss();if(!closed)Fail(ex);}
    }
    void Save(Preference next,Action? after=null,bool updateStartup=false,string? switchFrom=null)
    {
        Work("Applying settings",()=>Task.Run(()=>session.Configure(next,updateStartup,switchFrom)),()=>{
            trayChanged();
            Render(false);
            if(session.Issue!=null)Toast(session.Issue,Amber);
            else Toast("Settings saved");
            after?.Invoke();
        });
    }
}
