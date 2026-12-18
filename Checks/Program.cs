// SPDX-License-Identifier: GPL-3.0-only
using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using PhantomGuard.Desktop;
using PhantomGuard.Guard;

internal static partial class Program
{
    static IEnumerable<T> Walk<T>(DependencyObject root) where T:DependencyObject
    {
        if(root is T match)yield return match;
        for(int i=0;i<VisualTreeHelper.GetChildrenCount(root);i++)
            foreach(var node in Walk<T>(VisualTreeHelper.GetChild(root,i))) yield return node;
    }

    [STAThread]
    static int Main(string[] args)
    {
        if(args is ["--update-checks"])return UpdateChecks.Run();
        if(args is ["--github-release"])return UpdateChecks.Published().GetAwaiter().GetResult();
        if(args is ["--verify-release",var folder])return UpdateChecks.VerifyBuild(folder);
        var testDir=Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,"..","ui-"+Guid.NewGuid().ToString("N")));
        var inbox=Path.Combine(testDir,"Downloads");
        Directory.CreateDirectory(inbox);
        using var session=new GuardSession(testDir,true,inbox){FixtureProvider=(_,_)=>BufferVerdict.NoDetection};
        var app=new GuardApp(session);
        SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(app.Dispatcher));
        if(args.Length>0 && args[0]=="--idle")return IdleBench.Run(session,app,args.Contains("--after-open"));
        if(args.Contains("--cycle"))return WindowCycle.Run(session,app);
        app.PrepareDashboard();
        if(args.Contains("--accessibility"))return CheckAccessibility(session,testDir);
        var window=new MainWindow(session,()=>{},()=>{});
        var shell=(Grid)window.Content;
        int n=0;
        void Require(bool ok,string label)
        {
            if(!ok)throw new Exception("Failed: "+label);
            n++;
        }
        void Pump(int ms=60)
        {
            var frame=new DispatcherFrame();
            var timer=new DispatcherTimer{Interval=TimeSpan.FromMilliseconds(ms)};
            timer.Tick+=(_,_)=>{frame.Continue=false;timer.Stop();};
            timer.Start();Dispatcher.PushFrame(frame);
        }
        void Arrange(int width=1192,int height=803)
        {
            shell.Measure(new Size(width,height));
            shell.Arrange(new Rect(0,0,width,height));shell.UpdateLayout();
            Pump(25);
            shell.UpdateLayout();
        }
        void Click(string name)
        {
            var action=Walk<Button>(shell).FirstOrDefault(b=>b.IsEnabled&&AutomationProperties.GetName(b)==name);
            if(action==null)throw new Exception("Missing button: "+name+" / "+string.Join(",",Walk<Button>(shell).Select(AutomationProperties.GetName)));
            action.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            for(int i=0;i<100&&window.Busy;i++)Pump(80);
            Require(!window.Busy,"operation finished");
            Arrange();
        }
        void Capture(string name,int width=1192,int height=803,double scale=1)
        {
            Arrange(width,height);
            var shot=new RenderTargetBitmap((int)(width*scale),(int)(height*scale),96*scale,96*scale,PixelFormats.Pbgra32);
            shot.Render(shell);
            var png=new PngBitmapEncoder();
            png.Frames.Add(BitmapFrame.Create(shot));
            using var output=File.Create(Path.Combine(Directory.CreateDirectory("Checks/bin/previews").FullName,name+".png"));
            png.Save(output);
            Console.WriteLine("Captured "+name);
        }
        bool Includes(string label)=>Walk<TextBlock>(shell).Any(t=>t.Text.Contains(label,StringComparison.OrdinalIgnoreCase));
        var lines=new WispDialogue();
        foreach(bool asleep in new[]{false,true})
        {
            var round=Enumerable.Range(0,lines.Count(asleep)).Select(_=>lines.Next(asleep)).ToArray();
            Require(round.Length>=(asleep?10:40)&&round.Distinct().Count()==round.Length,"dialogue deck has no repeats");
            Require(round[^1]!=lines.Next(asleep),"no immediate repeat across dialogue rounds");
        }
        Capture("welcome");
        if(args.Contains("--motion"))
        {
            // A live WPF presentation source drives animation clocks. A detached
            // RenderTargetBitmap alone never advances their timestamps.
            window.WindowStartupLocation=WindowStartupLocation.Manual;
            window.ShowInTaskbar=false;
            window.Left=-20000;
            window.Top=-20000;
            window.ShowActivated=false;
            window.Show();
            Pump(200);
            var mascot=Walk<Wisp>(shell).Single();
            var hello=Walk<Button>(shell).Single(b=>AutomationProperties.GetName(b)=="Say hello to Wisp");
            var stars=Walk<Ambience>(shell).SelectMany(a=>Walk<System.Windows.Shapes.Path>(a))
                .Select(p=>p.RenderTransform).OfType<TranslateTransform>().ToArray();
            var art=(Grid)Walk<NightSky>(shell).Single().Parent;
            var destination=Directory.CreateDirectory("Checks/bin/frames").FullName;
            Console.WriteLine($"System motion={SystemParameters.ClientAreaAnimation}, app motion={session.Settings.Motion}");
            var dial=Walk<Canvas>(art).Select(c=>c.RenderTransform).OfType<RotateTransform>().First();
            var observed=Walk<FrameworkElement>(mascot).Select(c=>c.RenderTransform).OfType<TransformGroup>().First();
            var bob=observed.Children.OfType<TranslateTransform>().First();
            double initialAngle=dial.Angle,initialHeight=bob.Y;
            mascot.Follow(new Point(mascot.ActualWidth*.85,mascot.ActualHeight*.4));
            Pump(250);
            Require(mascot.GazeX>3,"Wisp looks toward the pointer");
            mascot.Follow(null);
            Pump(420);
            Require(Math.Abs(mascot.GazeX)<.01,"Gaze returns to center");
            var frame=new RenderTargetBitmap(448,272,96,96,PixelFormats.Pbgra32);
            var scene=new DrawingVisual();
            var src=new VisualBrush(art) {ViewboxUnits=BrushMappingMode.Absolute,Viewbox=new Rect(art.ActualWidth-448,0,448,272),Stretch=Stretch.Fill};
            using(var g=scene.RenderOpen())g.DrawRectangle(src,null,new Rect(0,0,448,272));
            var unique=new HashSet<string>();
            for(int i=0;i<92;i++)
            {
                if(i==20||i==46||i==67)hello.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Pump(40);
                if(i==23)Require(stars.Any(s=>s.Y<0),"Stars lift when greeting Wisp");
                frame.Clear();
                frame.Render(scene);
                var png=new PngBitmapEncoder();
                png.Frames.Add(BitmapFrame.Create(frame));
                using var buffer=new MemoryStream();
                png.Save(buffer);
                var bytes=buffer.ToArray();
                unique.Add(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)));
                File.WriteAllBytes(Path.Combine(destination,$"{i:D3}.png"),bytes);
            }
            Console.WriteLine($"{unique.Count} distinct mascot frames");
            Require(unique.Count>45,"Animation is changing frames");
            Require(Math.Abs(dial.Angle-initialAngle)>5,"Dial is moving on first launch");
            Require(Math.Abs(bob.Y-initialHeight)>.001,"Hood animation is running");
            hello.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Pump(345);
            double sleeve=mascot.SleeveAngle;
            Require(mascot.ReactionHeight < -2&&sleeve < -5,"Reaction has lift and arm movement");
            mascot.Cheer();
            Require(Math.Abs(mascot.SleeveAngle-sleeve)<1,"A second tap preserves the live pose");
            window.WindowState=WindowState.Minimized;
            Pump(200);
            Require(!dial.HasAnimatedProperties && !bob.HasAnimatedProperties&&!mascot.Reacting,"No animation clocks while minimized");
            Require(stars.All(s=>!s.HasAnimatedProperties),"Minimizing clears the greeting stars");
            window.WindowState=WindowState.Normal;
            Pump(180);
            Require(dial.HasAnimatedProperties && bob.HasAnimatedProperties,"Motion resumes on restore");
            Console.WriteLine("PASS: native motion, minimize and restore");
            window.Navigate(PageKind.Settings);
            var oldPage=Walk<Border>(shell).Single(b=>b.Background is VisualBrush);
            Require(!oldPage.IsHitTestVisible,"Outgoing tab cannot take input");
            Capture("tab-transition");
            Pump(380);
            Require(oldPage.Background==null&&Includes("Start with Windows"),"Old tab released after navigation");
            window.Navigate(PageKind.Protection);
            Pump(35);
            window.Navigate(PageKind.Quarantine);
            window.Navigate(PageKind.Connections);
            window.Navigate(PageKind.Activity);
            Pump(400);
            var searchField=Walk<TextBox>(shell).Single(t=>AutomationProperties.GetName(t)=="Search events");
            Require(oldPage.Background==null&&searchField.IsVisible,"Rapid switches settle on Activity");
            Click("Scans");
            Click("All");
            Require(Walk<TextBox>(shell).Contains(searchField),"Filters keep the search field in place");
            Click("Settings");
            Pump(350);
            Click("Motion on");
            window.Navigate(PageKind.Activity);
            Require(oldPage.Background==null,"Motion off skips page effects");
            Click("Settings");
            Click("Motion off");
            window.Navigate(PageKind.Overview);
            window.WindowState=WindowState.Minimized;
            Pump(200);
            Require(oldPage.Background==null,"Minimizing releases the previous page");
            Console.WriteLine("PASS: tab changes, interruption, filters and minimize");
            window.Close();
            return 0;
        }
        Require(MainWindow.DefenderNotice(new Health(true,"",DateTimeOffset.Now))==null,"no warning for reported real-time protection");
        Require(MainWindow.DefenderNotice(new Health(false,"",DateTimeOffset.Now))?.Contains("off")==true,"show Defender off");
        Require(MainWindow.DefenderNotice(new Health(null,"",DateTimeOffset.Now))?.Contains("confirm")==true,"show unverified Defender state");
        Click("Automatic setup");
        Require(!window.CanNavigate,"tray shortcuts do not dismiss open dialogs");
        Capture("automatic");
        Require(Includes("Automatic quarantine")&&Includes("Daily protection test")&&Includes("28 synthetic decoys"),"automatic setup explains what it will do");
        Capture("automatic-small",780,462);
        Capture("automatic-150",910,490,1.5);
        var enable=Walk<Button>(shell).Single(b=>AutomationProperties.GetName(b)=="Enable protection");
        var pos=enable.TransformToAncestor(shell).Transform(new Point(0,0));
        Require(pos.Y>=0&&pos.Y+enable.ActualHeight<=490&&pos.X+enable.ActualWidth<=910,
            "automatic setup action stays inside a 150 percent laptop viewport");
        Click("Cancel");
        Require(!session.Settings.Configured&&!session.Settings.Downloads&&session.Startup.State==StartupState.Missing,
            "cancel creates no monitors, startup or quarantine");
        window.OfferScan(@"C:\Fixture\example.exe");
        Arrange();
        Require(Includes("example.exe")&&Includes("Start scan"),"file drop requires review before scanning");
        Click("Cancel");
        var plain=Path.Combine(testDir,"local example.txt");
        File.WriteAllText(plain,"PhantomGuard check");
        window.OfferScan(plain);Arrange();
        Capture("scan-choices");
        window.FindActivity();Arrange();
        Require(Includes("Scan this file?"),"search shortcut never closes the scan confirmation");
        Click("Quick check");
        Require(Includes("Quick check report")&&Includes("Not requested")&&!Includes("Exit code"),
            "quick check never claims the Defender command ran");
        Click("Done");
        Click("Activity");Click("Scans");Click("No detection reported");
        Require(Includes("Quick check report")&&Includes("local example.txt"),"saved quick report opens without launching a file");
        Click("Done");
        window.OfferScan(@"\\remote\example.exe");
        Arrange();
        Require(Includes("Choose a local file")&&!Includes("Start scan"),"network file drop refused");
        Click("Close");
        Click("Settings");
        Require(Includes("Start with Windows")&&session.Startup.State==StartupState.Missing,"startup is visible before setup");
        Capture("startup-off");
        Click("Start with Windows off");
        Require(!session.Settings.Configured&&session.Startup.State==StartupState.Registered&&!session.Settings.CanStartInTray,"pre-setup launch opens dashboard without monitoring");
        Click("Overview");
        Click("Customize");
        Capture("preset");
        Click("Strict");Click("Continue");
        Capture("decoys");
        Require(Includes("28 of 28 selected"),"full set preselected for fresh setup");
        Click("Starter 3");Click("seedphrase.txt off");
        Require(Includes("4 of 28 selected"),"choose a specific wallet file");
        Click("Sessions");Click("cookies.txt off");Click("discordtoken.txt off");
        Require(Includes("6 of 28 selected"),"select inert session backups");
        Capture("sessions");
        Click("Recovery");Click("All 28");
        Require(Includes("backup-codes.txt"),"recovery templates");
        Click("Continue");
        Capture("options");
        Click("Start monitoring");
        Require(session.Settings.Mode==Preset.Strict&&session.Settings.Configured&&session.Settings.ChoseSetup,"strict setup persisted");
        Click("Test sensors");
        Require(Includes("Sensors responded"),"test dialog");
        Capture("test");
        Click("Done");
        session.Log(Kind.SignIn,Level.Review,"Example sign-in change","Illustrative test record.");
        window.Navigate(PageKind.Overview,false);
        Capture("watching");
        Require(window.CanNavigate&&!Includes("Automatic setup"),"custom setup keeps the primary dashboard action");
        Capture("compact",950,640);
        Capture("small",780,462);
        Require(Walk<Button>(shell).Any(b=>b.ToolTip as string=="Protection"),"compact navigation keeps labels");
        Capture("wide-restored");
        Require(!Walk<Button>(shell).Any(b=>b.ToolTip as string=="Protection"),"wide navigation restores text");
        Click("Protection");
        Capture("protection");
        Click("Review evidence");
        Require(Includes("Launch status unknown")&&Includes("policy ID")&&Includes("attempt window"),"missing launch context stays unknown");
        Click("Keep closed");
        CheckReaderRestart(Require,testDir);
        Require(session.Response==ReaderStatus.Off&&Includes("Off for this session"),"reader response defaults off");
        Click("Set up response");
        Require(Includes("File System success auditing")&&Includes("Internet blocking is unverified"),"reader setup scope");
        Click("Cancel");
        Require(session.Response==ReaderStatus.Off,"cancel leaves response off");
        Click("Review launch response");
        Require(Includes("Process Creation success auditing")&&Includes("No decoy read is required")&&Includes("already started"),"opt-in running download limits");
        Click("Cancel");
        Require(!session.DownloadResponse&&session.Response==ReaderStatus.Off,"running downloads remain off");
        ReaderBoundary monitor=null!;
        ReaderRecovery.For(session).Start(()=>monitor=session.StartFixtureResponse());
        var reader=new UiReader();
        window.PresentHold();
        Require(window.CanNavigate,"armed session alone does not open a review");
        monitor.FixtureHold(reader,reader);
        window.PresentHold();Arrange();
        Require(Includes("Review reader incident")&&Includes("Synthetic review")&&Includes("Traffic denial"),"verified hold opens directly without a decoy alert");
        Click("Keep controls");
        window.PresentHold();
        Require(window.CanNavigate&&reader.Disposals==0,"unchanged hold stays silent after dismissal");
        Click("Overview");
        Require(Includes("Process pause")&&Includes("Network filters")&&Includes("Installed")&&Includes("Traffic denial")&&Includes("Unverified")&&
            GuardApp.TrayLabel(session).Contains("Review reader"),"dashboard and tray show incident");
        Capture("reader-incident",950,640,1.5);
        Require(!app.TryEndResponse(()=>window),"quit refuses a held reader");
        Require(new ReaderRecovery(testDir).Pending,"quit refusal preserves recovery marker");
        Arrange();
        Require(Includes("Quit blocked"),"quit explains temporary controls");
        Click("Keep controls");
        Require(reader.Disposals==0,"dismiss keeps both controls");
        Click("Review incident");Click("Review ending app");
        Require(Includes("End this paused app?")&&Includes("Unsaved work"),"ending requires a separate warning");
        Click("Keep controls");
        Require(session.Response.Paused&&reader.Disposals==0,"cancelling end leaves both controls intact");
        Click("Review incident");Click("Review release");
        Capture("reader-release",780,462);
        session.ReleaseReader(session.Response);
        var replacement=new UiReader();
        monitor.FixtureHold(replacement,replacement);
        Click("Release reader");
        Require(Includes("Action incomplete")&&replacement.Disposals==0&&session.Response.Held,"late click cannot release identical replacement");
        Click("Close");Click("Protection");Click("Review incident");Click("Review release");Click("Release reader");
        Require(!session.Response.Held&&replacement.Disposals==2,"explicit release removes both controls");
        monitor.FixtureHold(new UiReader(),null);
        Click("Overview");
        Require(Includes("Paused")&&Includes("Unconfirmed"),"pause without verified filters");
        Click("Review incident");Click("Review release");
        monitor.CheckCoverage(false);
        window.PresentHold();Arrange();
        Require(Includes("Incident changed")&&!Includes("Release this reader?")&&session.Response.Held,"coverage change retires stale confirmation");
        Click("Close");
        Click("Protection");
        Require(Includes("coverage lost")&&session.Response.Held,"lost coverage keeps incident visible");
        session.ReleaseReader(session.Response);
        Require(GuardApp.TrayLabel(session).Contains("interrupted"),"tray flags interrupted response");
        Click("Protection");Click("Stop response");
        Require(session.Response==ReaderStatus.Off&&app.TryEndResponse(()=>window),"stop and quit after review");
        Require(!new ReaderRecovery(testDir).Pending,"clean stop clears recovery marker");
        ReaderRecovery.For(session).Start(()=>monitor=session.StartFixtureResponse(true));
        var running=new UiReader();
        monitor.FixtureHold(running,running);
        window.PresentHold();Arrange();
        Require(Includes("Review running download")&&GuardApp.TrayLabel(session).Contains("running download"),"running download review without decoys");
        Click("Review ending app");
        session.ReleaseReader(session.Response);
        var newer=new UiReader();
        monitor.FixtureHold(newer,newer);
        Click("End app");
        Require(Includes("Action incomplete")&&newer.Alive&&newer.Disposals==0,"stale end cannot touch a newer download");
        Click("Close");window.PresentHold();Arrange();
        Click("Review ending app");Click("End app");
        Require(!newer.Alive&&newer.Disposals==2&&!session.Response.Held&&running.Alive,"only reviewed fixture exits");
        Click("Stop response");
        Require(!session.DownloadResponse&&!new ReaderRecovery(testDir).Pending,"download session stops cleanly");
        Click("Auto quarantine off");
        Capture("auto-quarantine");
        Click("Cancel");
        Require(!session.Settings.AutoQuarantine&&!session.Settings.Downloads,"cancel automatic quarantine leaves checks untouched");
        Click("Auto quarantine off");Click("Enable quarantine");
        Require(session.Settings.CanQuarantine&&session.Settings.Downloads,"quarantine explicitly enables download checks");
        Click("Pause");Click("Pause");
        Require(!session.Settings.Active&&!session.Settings.CanQuarantine,"paused");
        Click("Overview");
        Capture("resting");
        Require(Walk<Wisp>(shell).Single().Resting,"Wisp rests while monitoring is paused");
        Click("Protection");
        Click("Resume");
        Require(session.Settings.Active,"resumed");
        Click("Overview");
        Require(!Walk<Wisp>(shell).Single().Resting,"Wisp wakes on resume");
        Click("Protection");
        Click("Change");Click("Observe");Click("Apply preset");
        Require(session.Settings.Mode==Preset.Observe&&!session.Settings.CanQuarantine,"observe mode suspends quarantine");
        Click("New download checks on");
        Require(!session.Settings.Downloads&&!session.Settings.AutoQuarantine,"disabling download checks revokes automatic quarantine");
        Click("Activity");
        Capture("activity");
        var noHit=Defender.Describe("Example document.pdf",1572864,1500,0,new ScanEvents(true,[]),true);
        window.ShowScan(noHit,true);
        Capture("scan-report");
        Require(Includes("No detection reported")&&Includes("Example document.pdf")&&Includes("Save report"),"inline scan report");
        Click("Done");
        var executable=Path.Combine(Vault.Inbox,"example.exe");
        var review=Defender.Combine(noHit with {FileName="example.exe"},
            new FileReview(new Candidate(executable,"sample",1572864,0,"sample"),BufferVerdict.NoDetection,false,
            "Possible remote access. The file references networking and screen capture. Legitimate tools can do this too.",true){Signature="No embedded signature"},true);
        window.ShowScan(review,true);
        Capture("scan-review");
        Require(Includes("Review before opening")&&Includes("Possible remote access")&&Includes("Quarantine this file"),"local warning and manual quarantine on a current result");
        Click("Quarantine this file");Click("Cancel");
        Require(Includes("File scan report")&&Includes("Quarantine this file"),"cancel quarantine returns to the current report");
        Capture("scan-review-150",910,490,1.5);
        var quarantine=Walk<Button>(shell).Single(b=>AutomationProperties.GetName(b)=="Quarantine this file");
        Require(quarantine.TransformToAncestor(shell).Transform(new Point(0,quarantine.ActualHeight)).Y<365,
            "quarantine stays near the decision in the short report");
        Click("Done");
        window.ShowScan(review);
        Arrange();
        Require(Includes("Review before opening")&&!Includes("Quarantine this file"),"historical reports never target a file");
        Click("Done");
        var found=Defender.Describe("Example download.zip",13000,2650,0,new ScanEvents(true,
            [new ScanEvent(1117,"example","Example:Win32/Fixture","High","Quarantine")]),false);
        session.RecordScan(found);
        Click("Activity");Click("Scans");
        Require(Includes("Example download.zip")&&!Includes("Example sign-in change"),"scans history filter");
        Capture("scan-history",780,462);
        Click("Threat detected");
        Require(Includes("Quarantine")&&Includes("Example:Win32/Fixture")&&Includes("High")&&Includes("File scan report"),"reopen report from Activity");
        Capture("scan-finding");
        Click("Done");
        window.ShowScan(Defender.Describe("Example.zip",15432,900,0,new ScanEvents(false,[]),true),true);
        Capture("scan-unverified");
        Require(Includes("Result unverified"),"unavailable scan log shown in app");
        Click("Done");
        Click("Tests");
        Require(!Includes("Example sign-in change"),"tests filter");
        for(int i=1;i<=53;i++)
            session.Events.Add(new PhantomGuard.Guard.Entry(DateTimeOffset.Now,Kind.System,Level.Info,$"Fixture event {i:D2}","Inert history row."));
        Click("Activity");
        Require(Includes("Fixture event 53")&&!Includes("Fixture event 01"),"first history page is bounded");
        Click("Next");
        Require(Includes("Fixture event 01")&&!Includes("Fixture event 53"),"next history page");
        Click("Previous");
        var search=Walk<TextBox>(shell).Single();
        search.Text="event 01";Arrange();
        Require(Includes("Fixture event 01")&&!Includes("Fixture event 53"),"search across the full history");
        search.Text="";
        Click("Quarantine");
        Capture("quarantine");
        Click("Settings");
        Capture("settings");
        Require(Includes("Check for updates")&&Includes("View releases")&&Includes(UpdateFeed.Current),"update controls and installed version");
        Click("Automatic checks on");
        Require(!UpdateState.Read(Path.Combine(testDir,"updates-v1.json")).Automatic,"daily checks can be disabled");
        Click("Automatic checks off");
        Require(UpdateState.Read(Path.Combine(testDir,"updates-v1.json")).Automatic,"daily checks can be enabled");
        Require(Includes("Shortcut ready")&&session.Settings.CanStartInTray,"shortcut and quiet launch");
        Click("Start in tray on");
        Require(!session.Settings.CanStartInTray&&session.Startup.State==StartupState.Registered,"launch dashboard at sign-in");
        Click("Start in tray off");
        Click("Close to system tray on");
        Require(!session.Settings.CanStartInTray,"never start invisibly without tray");
        Click("Close to system tray off");
        Click("Start with Windows on");
        Require(session.Startup.State==StartupState.Missing&&!session.Settings.WantsStartup,"switch removes the test shortcut");
        Click("Start with Windows off");
        File.Delete(Path.Combine(testDir,Login.LinkName));
        Click("Settings");
        Require(Includes("Shortcut missing"),"display lost startup registration");
        Click("Repair");
        Require(session.Startup.State==StartupState.Registered,"restore missing startup shortcut in test directory");
        var priorCopy=Path.Combine(testDir,Path.GetFileName(Environment.ProcessPath!));
        File.Copy(Environment.ProcessPath!,priorCopy);
        File.Delete(Path.Combine(testDir,Login.LinkName));
        Login.WriteLink(Path.Combine(testDir,Login.LinkName),priorCopy);
        Click("Settings");
        Require(Includes("Other copy"),"notice old portable copy");
        Click("Start with Windows off");
        Click("Cancel");
        Require(session.Startup.State==StartupState.OtherCopy,"cancel preserves previous startup target");
        Click("Start with Windows off");
        Click("Use this copy");
        Require(session.Startup.State==StartupState.Registered,"confirm shortcut migration");
        Capture("startup-compact",780,462);
        Arrange();
        Click("How local privacy works");
        Require(Includes("Other apps can still use the internet"),"local privacy explanation");
        Click("Close");
        Click("Edit rules");
        Click("5");Click("Apply rules");
        Require(session.Settings.Threshold==5,"alert threshold changed");
        Click("Configure");
        Click("Use Windows audit events off");
        Click("Automatic reader checks off");Click("Cancel");
        Require(!session.Settings.CheckReaders&&!session.Settings.Audit,"discard unconfirmed reader choices");
        Click("Minimal history off");
        Require(session.Settings.MinimalHistory,"private history enabled");
        Click("Advanced view off");
        Require(Includes("PhantomGuard CPU use"),"advanced performance rows");
        Click("Advanced view on");
        Click("Motion on");
        Require(!session.Settings.Motion,"motion off");
        Click("Preview");
        Require(!Includes("Example sign-in change"),"redaction");
        Click("Close");
        Click("Overview");
        Require(!Walk<Canvas>(shell).Any(c=>c.RenderTransform is RotateTransform {HasAnimatedProperties:true}),"motion off stops the dials");
        Click("Say hello to Wisp");
        var firstLine=string.Join("|",Walk<TextBlock>(shell).Select(t=>t.Text));
        Click("Say hello to Wisp");
        Require(firstLine!=string.Join("|",Walk<TextBlock>(shell).Select(t=>t.Text)),"click changes dialogue even with motion off");
        Capture("greeting");
        Click("Settings");
        Click("Reset");Click("Reset monitoring");
        Require(session.Startup.State==StartupState.Missing,"reset clears the test shortcut");
        Require(!session.Settings.Configured && session.Markers.Owned==0,"reset");
        session.ClearHistory();
        Click("Automatic setup");Click("Enable protection");
        Require(session.Settings.CanQuarantine&&session.Settings.Automatic&&session.DownloadEvents&&
            session.Markers.Owned==28&&session.Startup.State==StartupState.Registered,"automatic setup starts the requested checks");
        Click("Protection");
        Require(session.Settings.CompareSignIn,"automatic setup records the sign-in comparison choice");
        Click("Compare across launches on");Click("Compare across launches off");
        Click("Defender alerts on");Click("Sign-in watch on");
        Require(!session.Settings.CompareSignIn,"turning off startup checks revokes sign-in comparison");
        Click("Options");
        Capture("download-options");
        Click("Inspect ZIP downloads on");Click("Catch up automatically on");Click("Apply changes");
        Require(!session.Settings.InspectArchives&&!session.Settings.CatchUp&&session.Settings.CanQuarantine,"independent ZIP and catch-up choices");
        Click("Options");Click("Inspect ZIP downloads off");Click("Catch up automatically off");Click("Apply changes");
        Require(session.Settings.Automatic,"restore automatic coverage");
        Click("Pause");Click("15 minutes");Click("Pause");
        Require(GuardApp.TrayLabel(session).Contains("Paused until"),"tray tooltip includes timed resume");
        Require(!session.Settings.Active&&session.Settings.ResumeAt>DateTimeOffset.UtcNow,"scheduled pause");
        Click("Overview");Require(Includes("resume automatically"),"show automatic resume time");
        Click("Resume monitoring");
        Require(GuardApp.TrayLabel(session).Contains("Balanced"),"tray tooltip after resume");
        Require(session.Settings.Active&&session.Settings.ResumeAt==null,"resume cancels the timer");
        Click("Test protection");Click("Done");
        Click("Protection");Click("Results");
        Require(Includes("Automatic quarantine")&&Includes("Restore and verify"),"last check shows quarantine and restore");
        Click("Done");Click("Overview");
        Pump(2100);
        Capture("automatic-watching");
        Capture("dashboard-150",1040,680,1.5);
        Capture("automatic-compact",780,462);
        Arrange();
        var example=new DownloadReport("Example installer.exe",1072,"Malware detected","Synthetic detection.",
            DownloadResult.Held,true,170){Signature="No embedded signature"};
        session.RecordDownload(example);
        window.Navigate(PageKind.Overview,false);
        Capture("alert-overview");
        Require(Includes("1 alert to review")&&Includes("1 quarantined"),"urgent independent review count");
        Click("Review alerts");
        Capture("review-list");
        Require(Includes("Example installer.exe"),"pending warning visible");
        Click("Download quarantined");Capture("download-report");
        Require(Includes("No embedded signature"),"automatic report includes signature detail");
        Require(Includes("Catch-up")&&Includes("Encrypted copy verified")&&Includes("View quarantine"),"download action report");
        Click("Mark reviewed");
        Require(session.Events.Summary().Pending==0&&Includes("No alerts awaiting review"),"acknowledge alert without removing retained report");
        Click("Downloads");Require(Includes("Example installer.exe"),"download history retains reviewed report");
        for(int i=0;i<10;i++)
        {
            var receipt=new DownloadReport($"Routine-{i}.exe",42,"Unavailable","Check incomplete.",
                DownloadResult.NotChecked,i>=5,20);
            session.RecordDownload(receipt);
        }
        window.Navigate(PageKind.Overview,false);Arrange();
        Require(!Includes("Routine-")&&Includes("No alerts waiting"),"routine files stay off the dashboard");
        Click("Activity");Click("All");
        Require(!Includes("Routine-")&&Includes("Example installer.exe"),"default activity keeps real findings above routine checks");
        Click("Alerts");
        Require(!Includes("Routine-")&&Includes("Example installer.exe"),"alerts exclude routine receipts");
        Click("Downloads");
        Require(Includes("Routine-0.exe")&&Includes("Routine-9.exe"),"routine checks stay available in Downloads");
        session.RecordDownload(example with {Result=DownloadResult.HoldFailed,Name="Delayed.example.msi"});
        Click("Review alerts");
        Click("Mark all reviewed");
        session.RecordDownload(example with {Result=DownloadResult.Flagged,Name="New.example.exe"});
        Click("Mark reviewed");
        Require(session.Events.Summary().Pending==1&&Includes("New.example.exe"),"acknowledge preserves arrivals during confirmation");
        Click("Mark all reviewed");Click("Mark reviewed");
        Click("Activity");
        Capture("activity-small",780,462);
        Click("Overview");window.FindActivity();Arrange();
        Require(Walk<TextBox>(shell).Any(t=>AutomationProperties.GetName(t)=="Search events"),"activity search shortcut from dashboard");
        Click("Settings");Click("Reset");Click("Reset monitoring");
        Require(session.Markers.Owned==0&&!session.DownloadEvents&&session.Startup.State==StartupState.Missing,
            "reset ends automated monitoring and keeps local test history");
        window.Close();
        string recovery=Path.Combine(testDir,"recover");
        string restoredInbox=Path.Combine(recovery,"Downloads");
        Directory.CreateDirectory(restoredInbox);
        File.WriteAllText(Path.Combine(recovery,"preferences.json"),"{damaged");
        File.WriteAllText(Path.Combine(recovery,"events.sqlite"),"synthetic unreadable file");
        using(var repairing=new GuardSession(recovery,true,restoredInbox){FixtureProvider=(_,_)=>BufferVerdict.NoDetection})
        {
            window=new MainWindow(repairing,()=>{},()=>{});
            shell=(Grid)window.Content;
            Capture("recovery");
            Require(Includes("Monitoring is off")&&Includes("Check settings")&&!repairing.Settings.Active,
                "recovery dashboard makes the lack of monitoring explicit");
            Click("Activity");
            Require(Includes("temporary activity"),"temporary history warning visible");
            Click("Overview");Click("Automatic setup");
            Require(Includes("local backup")&&Includes("Start with Windows")&&
                repairing.Startup.State==StartupState.Missing,"recovery setup discloses backup and leaves Windows startup alone");
            Click("Enable protection");
            Require(repairing.Settings.CanQuarantine&&repairing.Settings.MinimalHistory&&
                !repairing.RecoveryNeeded&&repairing.Events.Temporary,"recovery through automatic setup");
            Click("Settings");Click("Reset");Click("Reset monitoring");
            window.Close();
        }
        Console.WriteLine($"PASS: {n} WPF checks");
        return 0;
    }
}
