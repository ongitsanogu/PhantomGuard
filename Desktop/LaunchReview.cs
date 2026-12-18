// SPDX-License-Identifier: GPL-3.0-only
using System.Windows;
using PhantomGuard.Guard;
using static PhantomGuard.Desktop.Ui;

namespace PhantomGuard.Desktop;

// Only an independent attempt observer can supply this context. Never construct
// one from a scan timestamp, decoy read, policy event or the current file alone.
internal sealed record ObservedLaunch(string ImagePath,string Sha256,Guid PolicyId,DateTimeOffset From,DateTimeOffset To,bool DenialConsistent)
{
    internal LaunchDecision Reconcile(LaunchDecision evidence)=>
        evidence==LaunchDecision.Blocked&&!DenialConsistent?LaunchDecision.Unknown:evidence;
}

internal sealed partial class MainWindow
{
    internal static string LaunchFinding(LaunchDecision decision)=>decision switch
    {
        LaunchDecision.Blocked=>"Blocked for this attempt. Windows recorded a matching enforced image denial.",
        LaunchDecision.WouldBlock=>"Would block in enforcement mode. The matching audit event does not confirm prevention.",
        _=>"Unknown. No conclusive matching evidence. Keep the file closed."
    };

    internal void ReviewLaunch(ObservedLaunch? attempt)
    {
        if(attempt==null)
        {
            Modal("Launch status unknown","No verified launch attempt is available. A check needs the original EXE path, SHA-256, policy ID and observed attempt window.",
                Stack(Text("A scan, a quarantine action or a missing Windows event cannot confirm whether an app ran. Keep the file closed.",14,Amber,false,true),
                    Text("Guest testing only · Select the original attempts.jsonl from a local LaunchLab audit or enforcement run. This reads evidence without starting the app.",13,Dim,false,true).Space(t:14),
                    ActionButton("Select guest record",SelectLaunchRecord).Space(t:10)),
                cancel:"Keep closed");
            return;
        }
        LaunchDecision result=LaunchDecision.Unknown;
        Work("Checking Windows launch evidence",()=>Task.Run(()=>{
            try
            {
                if(LaunchLabRecords.Matches(attempt))
                    result=attempt.Reconcile(LaunchEvidence.Check(attempt.ImagePath,attempt.Sha256,attempt.PolicyId,attempt.From,attempt.To));
            }
            catch(Exception ex) when(ex is IOException or UnauthorizedAccessException){result=LaunchDecision.Unknown;}
            session.Log(Kind.System,Level.Review,"Windows launch evidence",attempt.From.UtcDateTime.ToString("u")+" · "+LaunchFinding(result));
        }),()=>Modal("Windows launch evidence",Path.GetFileName(attempt.ImagePath)+" · "+attempt.From.UtcDateTime.ToString("u"),
            Stack(Text(LaunchFinding(result),14,Amber,false,true),
                Text($"Policy {attempt.PolicyId:D}\nSHA-256 {attempt.Sha256}\nThis result applies only to the selected attempt. Process entry and network activity require separate evidence.",13,Dim,false,true).Space(t:10)),cancel:"Keep closed"));
    }

    void SelectLaunchRecord()
    {
        var picker=new Microsoft.Win32.OpenFileDialog{Title="Select the original guest record",Filter="LaunchLab|attempts.jsonl",
            InitialDirectory=Path.GetTempPath(),DereferenceLinks=false,CheckFileExists=true};
        if(picker.ShowDialog(this)!=true)return;
        string file=picker.FileName;
        ObservedLaunch[] records=[];
        Work("Reading guest attempts",()=>Task.Run(()=>{
            try{records=LaunchLabRecords.Read(file,Path.GetTempPath());}
            catch(Exception ex) when(ex is IOException or InvalidDataException or UnauthorizedAccessException or FormatException or
                System.Text.Json.JsonException or InvalidOperationException or ArgumentException or KeyNotFoundException){records=[];}
        }),()=>{
            if(records.Length==0)
            {
                Modal("Launch status unknown","Could not verify the local run folder, Windows build, active policy or attempt details. Keep the file closed.",cancel:"Keep closed");
                return;
            }
            var choices=Stack();
            foreach(var attempt in records)
                choices.Children.Add(ActionButton(Path.GetFileName(attempt.ImagePath)+" · "+attempt.From.UtcDateTime.ToString("HH:mm:ss.fff")+" UTC",
                    ()=>ReviewLaunch(attempt)).Space(b:5));
            Modal("Select a launch attempt","Check one attempt against this guest’s Windows Code Integrity log.",choices,cancel:"Keep closed");
        });
    }

    FrameworkElement LaunchCard()=>Card(Setting("shield","Windows launch evidence",
        "Unknown · No verified attempt selected. Scans and quarantine are separate checks.",
        ActionButton("Review evidence",()=>ReviewLaunch(null)),Amber),16);
}
