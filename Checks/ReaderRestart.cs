// SPDX-License-Identifier: GPL-3.0-only
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Windows.Controls;
using PhantomGuard.Desktop;
using PhantomGuard.Guard;

internal static partial class Program
{
    static void CheckReaderRestart(Action<bool,string> require,string root)
    {
        var lab=Directory.CreateDirectory(Path.Combine(root,"Launch-"+Guid.NewGuid().ToString("N")));
        string run=Guid.NewGuid().ToString("N");
        var image=Path.Combine(lab.CreateSubdirectory(run).FullName,"Target.exe");
        File.WriteAllText(image,"Inert local text fixture");
        var expectedPolicy=Guid.NewGuid();
        var begin=DateTime.UtcNow.AddSeconds(-5);
        var line=JsonSerializer.Serialize(new{run,role="Target",phase="Audit",build=Environment.OSVersion.Version.ToString(),
            expectedPolicy,activePolicyIds=new[]{expectedPolicy},begin,end=begin.AddSeconds(1),result="Started",entry=true,beats=4,
            sha256=Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(image)))});
        var file=Path.Combine(lab.FullName,"attempts.jsonl");
        File.WriteAllText(file,line);
        var attempt=LaunchLabRecords.Read(file,root).Single();
        require(attempt.PolicyId==expectedPolicy&&attempt.From==begin&&LaunchLabRecords.Matches(attempt),"guest attempt context and hash");
        require(attempt.Reconcile(LaunchDecision.Blocked)==LaunchDecision.Unknown&&
            attempt.Reconcile(LaunchDecision.WouldBlock)==LaunchDecision.WouldBlock,"entry conflicts with denial but is consistent with audit");
        require((attempt with {DenialConsistent=true}).Reconcile(LaunchDecision.Unknown)==LaunchDecision.Unknown,"missing markers never prove denial");
        File.AppendAllText(image,"changed");
        require(!LaunchLabRecords.Matches(attempt),"changed image cannot be attributed");
        File.AppendAllText(file,Environment.NewLine+line);
        bool duplicate=false;
        try{LaunchLabRecords.Read(file,root);}catch(InvalidDataException){duplicate=true;}
        require(duplicate,"ambiguous run rejected");
        require(MainWindow.LaunchFinding(LaunchDecision.Unknown).Contains("Keep the file closed")&&
            MainWindow.LaunchFinding(LaunchDecision.WouldBlock).Contains("audit")&&
            MainWindow.LaunchFinding(LaunchDecision.Blocked).Contains("enforced"),"unknown, audit and enforcement are distinct");
        string folder=Directory.CreateDirectory(Path.Combine(root,"restart")).FullName;
        var marker=Path.Combine(folder,"reader-session.v1");
        var failed=new ReaderRecovery(folder);
        try{failed.Start(()=>throw new InvalidOperationException());}catch(InvalidOperationException){}
        require(!File.Exists(marker),"failed setup rolls back marker");
        File.WriteAllBytes(marker,Guid.NewGuid().ToByteArray());
        using var restarted=new GuardSession(folder,true);
        var recovery=ReaderRecovery.For(restarted);
        require(recovery.Pending&&restarted.Response==ReaderStatus.Off&&GuardApp.TrayLabel(restarted).Contains("previous"),"interrupted restart warns without rearming");
        var view=new MainWindow(restarted,()=>{},()=>{});
        var shell=(Grid)view.Content;
        shell.Measure(new System.Windows.Size(950,640));
        shell.Arrange(new System.Windows.Rect(0,0,950,640));
        require(Walk<TextBlock>(shell).Any(t=>t.Text==ReaderRecovery.Warning),"restart warning on overview");
        view.Close();
        File.WriteAllBytes(marker,Guid.NewGuid().ToByteArray());
        try{recovery.Acknowledge();}catch(IOException){}
        require(recovery.Pending&&File.Exists(marker),"stale acknowledgment preserves replacement");
        new ReaderRecovery(folder).Acknowledge();
        require(!File.Exists(marker)&&restarted.Response==ReaderStatus.Off,"acknowledgment only clears reminder");
    }
}
