// SPDX-License-Identifier: GPL-3.0-only
// --reports-only uses synthetic records. Only Debugging runs --disposable-guest in Windows Sandbox.
using PhantomGuard.Guard;
using System.Text.Json;

if(args is not (["--disposable-guest"] or ["--reports-only"]))return 2;
int count=0;
void Check(bool ok,string label)
{
    if(!ok)throw new InvalidOperationException(label);
    Console.WriteLine($"PASS {++count} {label}");
}
const string content="ordinary text";
var review=new FileReview(new Candidate(@"C:\Fixture\sample.txt","fixture",content.Length,0,"private digest"),BufferVerdict.NoDetection,false,null,false);
var primary=Defender.Describe("sample.txt",content.Length,5,0,new(true,[]),true);
ScanReport Combine(FileReview r)=>Defender.Combine(primary,r,true);
Check(Combine(review with {Partial=true}) is {Partial:true,Outcome:ScanOutcome.Unverified},"partial");
Check(Combine(review with {Match=null}).Outcome==ScanOutcome.Unverified,"unavailable manual records");
var warning=FileReview.Analyze("sample.exe","TcpClient CopyFromScreen"u8,out var runnable);
var advisory=review with {Concern=warning,Runnable=runnable};
Check(warning!=null&&!advisory.Hold&&Combine(advisory).Outcome==ScanOutcome.Review,"remote access indicators advisory only");
var policy=review with {Antivirus=BufferVerdict.Policy};
Check(!policy.Hold&&Combine(policy).Outcome==ScanOutcome.Review,"policy cannot quarantine");
var late=Defender.Merge(new(true,[]),new(false,[]));
Check(Defender.Describe("sample.txt",1,5,0,late,true).Outcome==ScanOutcome.Unverified,"late log failure");
var hit=new ScanEvent(1116,"fixture","synthetic","","");
var merged=Defender.Merge(new(true,[]),new(false,[hit]));
Check(Defender.Describe("sample.txt",1,5,0,merged,true) is {Outcome:ScanOutcome.Detection,Partial:true},"late detection retained");
var timeout=Defender.Describe("sample.txt",1,5,null,new(false,[]),true);
var positive=review with {Antivirus=BufferVerdict.Malware};
var report=Defender.Combine(timeout,positive,true);
Check(positive.Hold&&report.Outcome==ScanOutcome.Detection&&report.AsText().Contains(timeout.Explanation),"separate provider and Defender results");
Check(JsonSerializer.Deserialize<ScanReport>(JsonSerializer.Serialize(report))!.AsText()==report.AsText(),"history round trip");
Check(report.AsText().Contains("Running app  Not assessed"),"file scan has no process evidence");
Check(Defender.Combine(primary,review with {Match=true},false).Outcome==ScanOutcome.Unverified,"stale match");
Check(Combine(review with {Antivirus=BufferVerdict.Unavailable}).Outcome==ScanOutcome.Unverified,"missing AMSI");
Check(Defender.Combine(primary,null,true) is {FileStatus:FileState.Unavailable,Outcome:ScanOutcome.Unverified},"missing evidence");
Check(Defender.Combine(primary with {Bytes=Vault.Limit+1L},null,true) is {FileStatus:FileState.Skipped,Outcome:ScanOutcome.Unverified},"over limit");
foreach(var result in Enum.GetValues<DownloadResult>())
{
    var download=new DownloadReport("sample.txt",1,"Unavailable","Fixture",result,false,3){Selection=review.File};
    var text=download.AsText();
    Check(text.Contains("Confirmed at review time")==(result==DownloadResult.Held)&&
        text.Contains("Running app  Not assessed")&&!text.Contains("Fixture\\")&&!text.Contains(review.File.Digest!)&&!JsonSerializer.Serialize(download).Contains("Fixture\\"),result.ToString());
}
if(args[0]=="--reports-only")
{
    var quietCheck=new DownloadReport("fixture.zip",12,"Unavailable","Partial ZIP review.",DownloadResult.NotChecked,false,1);
    using var session=new GuardSession(Path.Combine(AppContext.BaseDirectory,"reports-"+Guid.NewGuid().ToString("N")),true);
    var recorded=new List<Entry>();
    session.Recorded+=recorded.Add;
    for(int i=0;i<10;i++)session.RecordDownload(quietCheck with {CatchUp=i%2==0});
    Check(recorded.Count==10&&recorded.All(e=>e.Level==Level.Info)&&
        session.Events.Summary() is {Pending:0,Urgent:0,Downloads:10},"incomplete checks stay in history without tray or bell alerts");
    session.RecordDownload(quietCheck with {LocalWarning=true});
    session.RecordDownload(quietCheck with {Result=DownloadResult.HoldFailed});
    Check(recorded[^2].Level==Level.Review&&recorded[^1].Level==Level.Warning&&
        session.Events.Summary() is {Pending:2,Urgent:1},"local warnings and quarantine failures remain actionable");
    Console.WriteLine($"Completed {count} report checks");
    return 0;
}
var root=Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString("N"));
var inbox=Directory.CreateDirectory(Path.Combine(root,"fixture")).FullName;
var path=Path.Combine(inbox,"sample.txt");
var vault=new Vault(root,inbox);
static BufferVerdict Quiet(byte[] _,string name)=>BufferVerdict.NoDetection;
Task<ScanReport> Quick()=>Defender.ReviewOnly(path,vault,Quiet);
Check((await Quick()).FileStatus==FileState.Unavailable,"missing file");
File.WriteAllText(path,"");
Check((await Quick()).FileStatus==FileState.Skipped,"empty file skipped");
using(var f=File.OpenWrite(path))f.SetLength(Vault.Limit+1L);
Check((await Quick()).FileStatus==FileState.Skipped,"oversize skipped");
File.WriteAllText(path,content);
var clean=await Quick();
Check(clean is {FileStatus:FileState.Checked,Partial:false,Outcome:ScanOutcome.NoDetectionReported,DefenderResult:"Not requested"},"quick scope");
review=FileReview.Read(path,vault,Quiet);
var failed=await Defender.ReviewOnly(path,vault,(_,_)=>throw new IOException());
Check(failed is {Provider:"Unavailable",Outcome:ScanOutcome.Unverified,Partial:true},"provider failure");
File.WriteAllText(path,content.ToUpperInvariant());
File.SetLastWriteTimeUtc(path,new DateTime(review.File.LastWrite,DateTimeKind.Utc));
Check(review.Recheck()==FileState.Changed,"same size and timestamp substitution");
var changed=await Defender.ReviewOnly(path,vault,Quiet,review.File);
Check(changed is {FileStatus:FileState.Changed,Selection:null,Outcome:ScanOutcome.Unverified},"stale review");

try {vault.Isolate(review.File);throw new Exception("stale hold");}catch(IOException){}
Check(File.Exists(path)&&vault.Items().Count==0,"stale hold refused");
File.WriteAllText(path,content);
var approved=FileReview.Read(path,vault,Quiet);
vault.Isolate(approved.File);
var held=vault.Items().Single();
Check(held.IsReadable&&!File.Exists(path),"manual quarantine");
var copy=Path.Combine(inbox,"copy.msi");
File.WriteAllText(copy,content);
var match=FileReview.Read(copy,vault,Quiet);
Check(match.Match==true&&match.Hold,"exact copy");
vault.Isolate(match.File,true);
var automatic=vault.Items().Single(i=>i.Key!=held.Key);
Check(!File.Exists(copy)&&automatic.IsReadable&&!automatic.MatchCopies,"automatic quarantine");
vault.Resolve(held,true);
Check(File.ReadAllText(path)==content&&!FileReview.Read(path,vault,Quiet).Hold,"restore revokes rule");
vault.Resolve(automatic,true);
Check(File.ReadAllText(copy)==content&&vault.Items().Count==0,"restore exact bytes");
Console.WriteLine($"Completed {count} checks");
return 0;
