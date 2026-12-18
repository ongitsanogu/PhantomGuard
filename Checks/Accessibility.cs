// SPDX-License-Identifier: GPL-3.0-only
using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using PhantomGuard.Desktop;
using PhantomGuard.Guard;

internal static partial class Program
{
    // Checks --accessibility uses the fixture session created by Main. No OS
    // keystrokes, scanners, policy changes or real reader controls are used.
    static int CheckAccessibility(GuardSession session,string root)
    {
        if(!session.IsFixture)throw new InvalidOperationException("Synthetic session required");
        session.Configure(new Preference{Configured=true,Monitoring=false,Motion=false,
            StartWithWindows=false,Place=Location.Private,DefenderWatch=false,StartupWatch=false});
        var output=Directory.CreateDirectory(Path.Combine(root,"accessibility")).FullName;
        Console.WriteLine("Synthetic renders in "+output);
        var window=new MainWindow(session,()=>{},()=>{}){
            WindowStartupLocation=WindowStartupLocation.Manual,Left=-20000,Top=-20000,
            ShowInTaskbar=false,ShowActivated=false,Width=780,Height=462};
        var shell=(Grid)window.Content;
        int checks=0,images=0;
        void Check(bool ok,string message)
        {
            if(!ok)throw new InvalidOperationException("Accessibility check failed: "+message);
            checks++;
        }
        void Layout()
        {
            shell.UpdateLayout();
            shell.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle,new Action(()=>{}));
            shell.UpdateLayout();
        }
        Button Find(string name)=>Walk<Button>(shell).Single(b=>b.IsVisible&&b.IsEnabled&&
            AutomationProperties.GetName(b)==name);
        void Open(string name)
        {
            var trigger=Find(name);
            trigger.BringIntoView();
            Layout();
            Check(trigger.Focus()&&trigger.IsKeyboardFocused,"focus "+name);
            trigger.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Layout();
        }
        void Escape()
        {
            var key=new KeyEventArgs(Keyboard.PrimaryDevice,PresentationSource.FromVisual(window)!,
                Environment.TickCount,Key.Escape){RoutedEvent=Keyboard.PreviewKeyDownEvent};
            window.RaiseEvent(key);
            Layout();
            Check(key.Handled&&window.CanNavigate,"Escape dismisses the modal");
        }
        void Visible(FrameworkElement element,string name)
        {
            var bounds=element.TransformToAncestor(shell).TransformBounds(new Rect(element.RenderSize));
            Check(bounds.Width>0&&bounds.Height>0&&bounds.Left>=-1&&bounds.Top>=-1&&
                bounds.Right<=shell.ActualWidth+1&&bounds.Bottom<=shell.ActualHeight+1,name+" within viewport "+bounds);
        }
        void Render(string name,int percent)
        {
            Layout();
            double scale=percent/100d;
            var shot=new RenderTargetBitmap((int)Math.Ceiling(shell.ActualWidth*scale),
                (int)Math.Ceiling(shell.ActualHeight*scale),96*scale,96*scale,PixelFormats.Pbgra32);
            shot.Render(shell);
            var encoder=new PngBitmapEncoder();
            encoder.Frames.Add(BitmapFrame.Create(shot));
            using var stream=File.Create(Path.Combine(output,$"{name}-{percent}.png"));
            encoder.Save(stream);
            images++;
        }
        void CheckFocus(Button button)
        {
            Check(button.IsKeyboardFocused,"keyboard focus on "+AutomationProperties.GetName(button));
            var ring=(Border)button.Template.FindName("Ring",button);
            Check(ring.BorderThickness.Left>=2&&ring.IsVisible,"visible focus ring");
            var stroke=((SolidColorBrush)ring.BorderBrush).Color;
            var label=Walk<TextBlock>(button).First();
            foreach(var color in ButtonColors(button.Background))
            {
                Check(Contrast(stroke,color)>=3,"focus contrast on "+label.Text);
                Check(Contrast(((SolidColorBrush)label.Foreground).Color,color)>=4.5,"label contrast on "+label.Text);
            }
        }
        void Dialog(string file,string title,string safe,string? action,params string[] facts)
        {
            Layout();
            var card=Walk<Border>(shell).Single(b=>AutomationProperties.GetName(b)==title);
            var overlay=(Border)card.Parent;
            var body=Walk<ScrollViewer>(card).Single();
            var first=Find(safe);
            var second=action==null?null:Find(action);
            Check(!window.CanNavigate&&KeyboardNavigation.GetTabNavigation(overlay)==KeyboardNavigationMode.Cycle,
                "modal tab scope "+title);
            Check(!card.HasAnimatedProperties&&!overlay.HasAnimatedProperties&&
                !card.RenderTransform.HasAnimatedProperties,"motion off for "+title);
            var labels=Walk<TextBlock>(card).ToArray();
            var heading=labels.First(t=>t.Text==title);
            Check(heading.FontSize>=18&&heading.FontWeight.ToOpenTypeWeight()>=600,"distinct title "+title);
            Check(AutomationProperties.GetHeadingLevel(heading)==AutomationHeadingLevel.Level1,"accessible heading "+title);
            if(file is "confirm" or "end" or "incident" or "unknown" or "launch" or "report")
                Check(labels.Any(t=>t.Background is LinearGradientBrush&&t.Padding.Left>=10),
                    "warning rule in "+title);
            foreach(string fact in facts)
            {
                var label=labels.FirstOrDefault(t=>t.Text.Contains(fact,StringComparison.OrdinalIgnoreCase));
                Check(label!=null&&label.ActualHeight>0,"written status "+fact);
                Check(Contrast(((SolidColorBrush)label!.Foreground).Color,Color.FromRgb(20,18,24))>=4.5,
                    "readable status "+fact);
            }
            CheckFocus(first);
            if(second!=null)
            {
                Check(first.MoveFocus(new TraversalRequest(FocusNavigationDirection.Next)),"Tab from "+safe);
                Layout();
                CheckFocus(second);
                Check(second.MoveFocus(new TraversalRequest(FocusNavigationDirection.Previous)),"Shift+Tab from "+action);
                Layout();
                CheckFocus(first);
            }
            foreach(var (w,h,dpi) in new[]{(780,462,100),(910,490,150),(780,462,200)})
            {
                window.Width=w;window.Height=h;Layout();
                Check(Math.Abs(shell.ActualWidth-w)<=1&&Math.Abs(shell.ActualHeight-h)<=1,"requested viewport");
                Visible(card,title);Visible(first,safe);
                if(second!=null)
                {
                    Visible(second,action!);
                    Check(first.TranslatePoint(new Point(first.ActualWidth,0),second).X<=0,"separate actions");
                }
                Check(body.ViewportHeight>0&&body.ScrollableWidth==0,"usable details area");
                foreach(var label in labels.Where(t=>t.Text.Length>80))
                    Check(label.TextWrapping==TextWrapping.Wrap&&label.ActualWidth<=card.ActualWidth,
                        "long labels wrap in "+title);
                foreach(var button in Walk<Button>(card).Where(b=>b.IsVisible&&b.IsEnabled))
                    Check(button.IsTabStop&&button.Focusable&&!string.IsNullOrWhiteSpace(AutomationProperties.GetName(button)),
                        "named tab stop in "+title);
                Render(file,dpi);
            }
            if(body.ScrollableHeight>0)
            {
                var previous=second??first;
                Check(previous.MoveFocus(new TraversalRequest(FocusNavigationDirection.Next))&&body.IsKeyboardFocusWithin,
                    "Tab reaches scrollable content in "+title);
                Check(body.Focus(),"focus details in "+title);
                Layout();
                var grip=Walk<Border>(body).Single(b=>b.Name=="Grip"&&b.IsVisible);
                Check(((SolidColorBrush)grip.Background).Color==Color.FromRgb(225,212,255),
                    "scroll focus cue in "+title);
                for(int i=0;i<20&&body.VerticalOffset<body.ScrollableHeight-1;i++)
                {
                    var pageDown=new KeyEventArgs(Keyboard.PrimaryDevice,PresentationSource.FromVisual(window)!,
                        Environment.TickCount,Key.PageDown){RoutedEvent=Keyboard.KeyDownEvent};
                    body.RaiseEvent(pageDown);Layout();
                    Check(pageDown.Handled,"Page Down handled in "+title);
                }
                Check(body.VerticalOffset>=body.ScrollableHeight-1,"Page Down reaches end of "+title);
                Visible(first,safe);
                if(second!=null)Visible(second,action!);
                if(file=="incident")
                {
                    Render("incident-end",100);
                    Visible(Find("Review ending app"),"optional incident review");
                }
            }
            Console.WriteLine("PASS "+title);
        }

        try
        {
            window.Show();Layout();
            window.Navigate(PageKind.Protection);Layout();
            Check(!window.Motion,"motion disabled");
            var setup=Find("Set up response");
            Check(AutomationProperties.GetHelpText(setup).Contains("Reader response"),"named setup context");
            Visible(setup,"Protection setup");
            Render("protection",150);
            Open("Set up response");
            Dialog("setup","Enable reader response?","Cancel",null,"For this session only","File System success auditing");
            Escape();
            Check(setup.IsKeyboardFocused,"setup restores focus");
            Open("Review launch response");
            Dialog("launch","Check running downloads?","Cancel",null,"does not prevent launch","already started");
            Escape();
            Open("Review evidence");
            Dialog("unknown","Launch status unknown","Keep closed",null,"No verified launch attempt","Keep the file closed");
            Escape();
            var fake=new UiReader();
            session.StartFixtureResponse().FixtureHold(fake,null);
            window.Navigate(PageKind.Protection);Layout();
            var review=Find("Review incident");
            Open("Review incident");
            Dialog("incident","Review reader incident","Keep controls","Review release",
                "Fixture.exe","Process pause","Paused","Network filters","Unconfirmed","Traffic denial","Unverified","Internet blocking is unverified");
            Open("Review release");
            Dialog("confirm","Release this reader?","Keep controls","Release reader",
                "Fixture.exe","Unconfirmed","may resume");
            Escape();
            Check(review.IsKeyboardFocused&&fake.Disposals==0,"Escape preserves the fixture and restores focus");
            Open("Review incident");
            Open("Review ending app");
            Dialog("end","End this paused app?","Keep controls","End app","Fixture.exe","Unsaved work");
            Escape();
            Check(fake.Disposals==0,"cancelling the end confirmation leaves the fixture alone");
            session.ReleaseReader(session.Response);
            session.StopResponse();
            var secondFake=new UiReader();
            session.StartFixtureResponse(true).FixtureHold(secondFake,secondFake);
            window.Navigate(PageKind.Protection);Layout();
            Open("Review incident");
            Dialog("running","Review running download","Keep controls","Review release",
                "Fixture.exe","Paused","Installed","Traffic denial","Unverified");
            Open("Review release");
            Dialog("running-confirm","Release this app?","Keep controls","Release app","may resume","Unverified");
            Escape();
            Check(secondFake.Disposals==0,"running download fixture preserved");
            string filename="Example-"+new string('x',105)+".zip";
            var report=Defender.Describe(filename,13000,2650,0,new ScanEvents(true,
                [new ScanEvent(1117,"example","Example:Win32/Fixture","High","Quarantine")]),false);
            window.ShowScan(report);
            Dialog("report","File scan report","Done","Save report",filename,"Example:Win32/Fixture","Severity","Action");
            Escape();
            window.ShowScan(Defender.Describe("Example.zip",15432,900,0,new ScanEvents(false,[]),true),true);
            Dialog("unverified","File scan report","Done","Save report","Result unverified");
            Escape();
            session.RecordDownload(new DownloadReport("Example installer.exe",1072,"Malware detected",
                "Synthetic detection.",DownloadResult.Held,true,170){Signature="No embedded signature"});
            window.Navigate(PageKind.Activity);Layout();
            Open("Download quarantined");
            Dialog("download","Download quarantined","Close","View quarantine",
                "Example installer.exe","No embedded signature","Encrypted copy verified");
            Escape();
            Console.WriteLine($"PASS: {checks} accessibility assertions, {images} renders");
            return 0;
        }
        finally {window.Close();}
    }

    static IEnumerable<Color> ButtonColors(Brush brush)=>brush switch
    {
        SolidColorBrush solid=>[solid.Color],
        GradientBrush gradient=>gradient.GradientStops.Select(s=>s.Color),
        _=>throw new NotSupportedException("Unsupported button brush")
    };

    static double Contrast(Color foreground,Color background)
    {
        static double Luminance(Color color)=>.2126*color.ScR+.7152*color.ScG+.0722*color.ScB;
        double a=Luminance(foreground),b=Luminance(background);
        return (Math.Max(a,b)+.05)/(Math.Min(a,b)+.05);
    }
}
