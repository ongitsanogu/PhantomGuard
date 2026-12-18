// SPDX-License-Identifier: GPL-3.0-only
using PhantomGuard.Desktop;
using PhantomGuard.Guard;
using LogItem=PhantomGuard.Guard.Entry;

int passed=0;
void Check(bool ok,string name)
{
    if(!ok)throw new InvalidOperationException(name);
    passed++;
}
var time=DateTimeOffset.UnixEpoch;
var scan=new ScanReport("example.bin",4,time,1,null,ScanOutcome.NoDetectionReported,"",[]);
string Label(ScanOutcome outcome,bool risk=false,string reason="")=>
    ActivityNotice.Scan(scan with {Outcome=outcome,RiskFound=risk,Explanation=reason}).Label;
Check(Label(scan.Outcome)=="No detection reported","no safety guarantee");
foreach(var incomplete in new[]{ScanOutcome.Incomplete,ScanOutcome.Unverified,ScanOutcome.Cancelled})
    Check(Label(incomplete)=="Inconclusive",incomplete.ToString());
Check(Label(ScanOutcome.Review,true)=="Suspected risk","warning");
Check(Label(ScanOutcome.Review)=="Source needs review","runnable");
Check(Label(ScanOutcome.Detection)=="Detection confirmed","detection");
Check(Label(ScanOutcome.QuarantineMatch)=="Matches a previous hold","match");
Check(Label(ScanOutcome.Incomplete,false,"This selection changed. Choose the file again.").Contains("changed"),"stale");
Check(Label(ScanOutcome.Detection,false,"The original file changed or is no longer available.").StartsWith("Detection"),"earlier detection");
var download=new DownloadReport("example.bin",4,"Blocked by policy","",DownloadResult.Flagged,false,1);
Check(ActivityNotice.Download(download).Label=="Suspected risk","content policy isn't launch denial");
Check(ActivityNotice.Download(download with {Provider="Malware detected"}).Label=="Detection confirmed","provider");
var held=new LogItem(time,Kind.Download,Level.Warning,"","",Download:download with {Result=DownloadResult.Held});
var failed=held with {Download=download with {Result=DownloadResult.HoldFailed}};
Check(ActivityNotice.For(held)?.Label=="Quarantine succeeded","held");
Check(ActivityNotice.For(failed)?.Label.Contains("failed")==true,"failed");
Check(ActivityNotice.Group(held)!=ActivityNotice.Group(failed),"separate groups");
Check(ActivityNotice.For(held with {Download=null})==null,"minimal history");
var incident=held with {Download=held.Download! with {Provider="Malware detected"}};
Check(ActivityNotice.Group(incident).StartsWith("Urgent"),"urgent");
Check(ActivityNotice.For(incident)!.Label=="Detection confirmed · Quarantine succeeded","separate outcomes");
Check(ActivityNotice.Incident.Contains("cannot stop a running app"),"process scope");
Check(ActivityNotice.Scan(scan with {FileStatus=FileState.Changed}).Label.Contains("changed"),"structured change");
Check(ActivityNotice.Scan(scan with {Partial=true}).Label=="Inconclusive","partial");
var launch=new LogItem(time,Kind.System,Level.Review,"Windows launch evidence","");
string Decision(LaunchDecision decision,string extra="")=>ActivityNotice.For(launch with {
    Detail=time.UtcDateTime.ToString("u")+" · "+MainWindow.LaunchFinding(decision)+extra})!.Label;
Check(Decision(LaunchDecision.WouldBlock).StartsWith("Audit only"),"audit");
Check(Decision(LaunchDecision.Blocked)=="Launch denied","enforced");
Check(Decision(LaunchDecision.Unknown).Contains("unknown"),"unknown");
Check(Decision(LaunchDecision.Blocked,"?").Contains("unknown"),"ambiguous");
foreach(bool catchUp in new[]{false,true})
{
    var pending=download with {Result=DownloadResult.NotChecked,Provider="Unavailable",CatchUp=catchUp};
    Check(pending.Priority==Level.Info&&ActivityNotice.Download(pending).Label=="Inconclusive",
        "ordinary incomplete checks stay in Activity without a popup");
    var warning=pending with {LocalWarning=true};
    var unsigned=warning with {Signature="No embedded signature",Reason=DownloadReport.NoProvider+" "+
        WindowsFileEvidence.Describe(0x800B0100).Caution};
    Check(unsigned.Priority==Level.Info&&ActivityNotice.Download(unsigned).Label=="Signature unverified",
        "missing signature alone stays in Downloads");
    Check((unsigned with {Reason="Potential remote access."}).Priority==Level.Review,
        "separate evidence survives an unsigned file");
    Check(warning.Priority==Level.Review&&warning.Title=="Review download"&&
        ActivityNotice.Download(warning).Label.Contains("Suspected risk"),"partial risk stays visible");
}
foreach(var outcome in new[]{DownloadResult.WindowsBlock,DownloadResult.HoldFailed,DownloadResult.Held,DownloadResult.Flagged})
    Check((download with {Result=outcome}).Priority==Level.Warning,"preserve urgent download alerts");
Console.WriteLine($"{passed} synthetic notification checks passed.");
