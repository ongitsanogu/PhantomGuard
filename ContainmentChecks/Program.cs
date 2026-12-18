// SPDX-License-Identifier: GPL-3.0-only
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using PhantomGuard.Guard;

if(Environment.UserName!="WDAGUtilityAccount"||!Directory.Exists(@"C:\PGInput")||
    !string.Equals(Path.GetDirectoryName(Environment.ProcessPath),args.Length==0?@"C:\PGHarness":Vault.Inbox,StringComparison.OrdinalIgnoreCase))return 98;
Directory.CreateDirectory(Vault.Inbox);
if(args is [string role,string port]&&role is "reader" or "control"&&int.TryParse(port,out int number))
    return await LabWorkload.Workload(role,number);
if(args.Length!=0)return 99;
int step=1;
var root=Path.Combine(Vault.Inbox,"lab-"+Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);
void Stage(int n,string label){step=n;Console.WriteLine(n+" "+label);}
void Require(bool ok){if(!ok)throw new IOException("Check failed at "+step);}
string FileAt(string name)=>Path.Combine(root,name);
void Signal(string name)=>File.WriteAllText(FileAt(name),"ok");
long Size(string file)=>File.Exists(FileAt(file))?new FileInfo(FileAt(file)).Length:0;
async Task Wait(Func<bool> ready,int ms=10000)
{
    long end=Environment.TickCount64+ms;
    while(!ready()&&Environment.TickCount64<end)await Task.Delay(80);
    Require(ready());
}
using var listener=new TcpListener(IPAddress.Loopback,0);
listener.Start();
_ = Task.Run(async ()=>{
    while(true)
    {
        var client=await listener.AcceptTcpClientAsync();
        _=Task.Run(async ()=>{
            using(client)try
            {
                var stream=client.GetStream();var b=new byte[1];
                while(await stream.ReadAsync(b)>0)await stream.WriteAsync(b);
            }catch(IOException){}
        });
    }
});
long launched=0;
Process Launch(string role)
{
    string file=Path.Combine(Vault.Inbox,role=="reader"?"PGReader.exe":"PGOther.exe");
    if(role=="reader")File.Copy(Environment.ProcessPath!,file,true);
    else Require(!SHA256.HashData(File.ReadAllBytes(file)).SequenceEqual(SHA256.HashData(File.ReadAllBytes(Environment.ProcessPath!))));
    if(role=="reader")launched=Stopwatch.GetTimestamp();
    return Process.Start(new ProcessStartInfo(file){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=root,
        ArgumentList={role,((IPEndPoint)listener.LocalEndpoint).Port.ToString()}})!;
}
bool online=Environment.GetEnvironmentVariable("PG_CONNECTIVITY_TEST")=="YES";
bool direct=Environment.GetEnvironmentVariable("PG_DOWNLOAD_TEST")=="YES";
if(direct&&online)return 96;
async Task Internet(string label,bool allow)
{
    if(!online)return;
    Signal(label);
    await Wait(()=>Size("reader"+label)>0&&Size("control"+label)>0,22000);
    string reader=File.ReadAllText(FileAt("reader"+label)),control=File.ReadAllText(FileAt("control"+label));
    Console.WriteLine("Microsoft connectivity check: "+label+" reader "+reader+" control "+control);
    Require(control=="ok"&&reader==(allow?"ok":"denied"));
}
try
{
    Stage(2,"set up isolated synthetic profile");
    using var session=new GuardSession();
    session.Recorded+=e=>Console.WriteLine(e.Title+" "+e.Detail);
    session.Configure(new Preference{Configured=true,StartWithWindows=false,StartupChosen=true,
        Downloads=direct,AutoQuarantine=false,Decoys=direct?[]:Templates.Full(),Alerts=false,DefenderWatch=false,StartupWatch=false});
    session.Begin();
    Stage(3,"prepare exact manual hold");
    string original=Path.Combine(Vault.Inbox,"manual-"+Guid.NewGuid().ToString("N")+".txt");
    File.Copy(Environment.ProcessPath!,original);
    session.Vault.Isolate(Vault.Inspect(original));
    Stage(4,direct?"process creation auditing":"verify Windows read auditing");
    void Arm(){if(direct)session.StartDownloadResponse();else session.StartResponse();}
    Arm();
    Require(session.Response.Armed);
    Stage(5,"healthy control and reader");
    using var control=Launch("control");
    await Wait(()=>Size("control-old")>=4&&Size("control-new")>=4);
    Require(!session.Response.Held);

    using var reader=Launch("reader");
    if(!direct)
    {
        await Wait(()=>Size("control-new")>=3&&Size("reader-new")>=3&&Size("reader-old")>=3);
        Stage(6,"single access must not restrict the reader");
        Signal("one");
        await Wait(()=>Size("seen1")>0);
        await Task.Delay(800);
        Require(!session.Response.Held);
        Stage(7,"external baseline");
        await Internet("baseline",true);
        Stage(8,"second decoy category");
        Signal("two");
    }
    await Wait(()=>session.Response.Held);
    Console.WriteLine(session.Response);
    Stage(9,"verify OS pause");
    Require(session.Response.Paused&&session.Response.App=="PGReader.exe");
    Console.WriteLine($"Pre-hold sample existing {Size("reader-old")} new {Size("reader-new")} beats {Size("reader-beat")}");
    var review=session.Response;
    try { session.StopResponse(); throw new IOException("Unexpected stop"); }
    catch(InvalidOperationException) { Require(ReferenceEquals(review,session.Response)); }
    await Task.Delay(250);
    var ticks=Size("reader-beat");var controlTicks=Size("control-beat");
    long observed=Stopwatch.GetTimestamp();
    await Task.Delay(1150);
    Require((direct||ticks>0)&&!reader.HasExited&&Size("reader-beat")==ticks&&Size("control-beat")>controlTicks);
    Stage(10,"verify installed filters");
    Require(session.Response.Filtered);
    session.ResumeLabReader();
    try { session.ReleaseReader(review); throw new IOException("Unexpected stale release"); }
    catch(InvalidOperationException) { Require(session.Response.Filtered); }
    await Wait(()=>Size("reader-beat")>ticks);
    await Wait(()=>Size("denied")>0);
    long read=direct?launched:long.Parse(File.ReadAllText(FileAt("read")));
    long denied=long.Parse(File.ReadAllText(FileAt("denied")));
    Require(read>=launched&&observed>=read&&denied>=read);
    Console.WriteLine($"Direct {direct} launch-to-trigger, pause sample, explicit denial ms {Stopwatch.GetElapsedTime(launched,read).TotalMilliseconds:F0} {Stopwatch.GetElapsedTime(read,observed).TotalMilliseconds:F0} {Stopwatch.GetElapsedTime(read,denied).TotalMilliseconds:F0}");
    await Task.Delay(900);
    Stage(11,"measure active reader traffic while control continues");
    var old=Size("reader-old");var fresh=Size("reader-new");var cOld=Size("control-old");var cNew=Size("control-new");
    await Task.Delay(2000);
    Console.WriteLine($"existing {Size("reader-old")-old}, new {Size("reader-new")-fresh}, control {Size("control-old")-cOld} / {Size("control-new")-cNew}");
    Require(Size("reader-old")==old&&Size("reader-new")==fresh&&Size("control-old")>cOld&&Size("control-new")>cNew);
    Stage(12,"external block");
    await Internet("blocked",false);
    Stage(13,"release");
    session.ReleaseReader(session.Response);
    await Wait(()=>Size("reader-new")>fresh,5000);
    await Internet("restored",true);
    Signal("done");
    await Task.WhenAll(reader.WaitForExitAsync(),control.WaitForExitAsync()).WaitAsync(TimeSpan.FromSeconds(8));
    Stage(14,"cleanup");
    session.StopResponse();
    Require(!session.Response.Held&&!session.Response.Armed);
    Arm();
    Require(session.Response.Armed&&!session.Response.Held);
    session.StopResponse();
    Console.WriteLine("PASS");
    return 0;
}
catch(Exception ex){Console.WriteLine(ex);return step;}
finally{Signal("done");}

public static class LabWorkload
{
public static async Task<int> Workload(string role,int port)
{
    if(Path.GetFileName(Environment.CurrentDirectory).StartsWith("lab-")==false)return 97;
    var limit=Stopwatch.StartNew();
    bool Active()=>!File.Exists("done")&&limit.Elapsed.TotalMinutes<3;
    void Tick(string suffix)=>File.AppendAllText(role+suffix,".");
    async Task Echo(bool persistent)
    {
        using var shared=new TcpClient();
        while(Active())
        {
            using var temp=new TcpClient();
            try
            {
                var client=persistent?shared:temp;
                using var timeout=new CancellationTokenSource(700);
                if(!client.Connected)await client.ConnectAsync(IPAddress.Loopback,port,timeout.Token);
                var stream=client.GetStream();
                await stream.WriteAsync(new byte[]{1},timeout.Token);
                if(await stream.ReadAsync(new byte[1],timeout.Token)==1)Tick(persistent?"-old":"-new");
            }
            catch(SocketException ex) when(!persistent&&ex.SocketErrorCode==SocketError.AccessDenied)
            {
                if(!File.Exists("denied")&&role=="reader")
                    File.WriteAllText("denied",Stopwatch.GetTimestamp().ToString());
            }
            catch(Exception){if(persistent)return;}
            await Task.Delay(170);
        }
    }
    _=Task.Run(()=>Echo(true));_=Task.Run(()=>Echo(false));
    bool first=false,second=false;
    while(Active())
    {
        Tick("-beat");
        if(role=="reader"&&Environment.GetEnvironmentVariable("PG_DOWNLOAD_TEST")!="YES")
        {
            string folder=GuardPaths.Folder(Location.Private,GuardPaths.Profile);
            if(!first&&File.Exists("one"))
            {
                _=File.ReadAllText(Path.Combine(folder,Decoys.FileName(Bait.Wallet)));
                File.WriteAllText("seen1","ok");first=true;
            }
            if(!second&&File.Exists("two"))
            {
                File.WriteAllText("prior",new FileInfo("reader-old").Length+" "+new FileInfo("reader-new").Length);
                File.WriteAllText("read",Stopwatch.GetTimestamp().ToString());
                _=File.ReadAllText(Path.Combine(folder,Decoys.FileName(Bait.Notes)));
                second=true;
            }
        }
        if(Environment.GetEnvironmentVariable("PG_CONNECTIVITY_TEST")=="YES")
        foreach(var label in new[]{"baseline","blocked","restored"})
            if(File.Exists(label)&&!File.Exists(role+label))
            {
                string result="unavailable";
                try
                {
                    using var web=new HttpClient(new HttpClientHandler{UseProxy=false,AllowAutoRedirect=false}){Timeout=TimeSpan.FromSeconds(8)};
                    if((await web.GetStringAsync("http://www.msftconnecttest.com/connecttest.txt")).Trim()=="Microsoft Connect Test")result="ok";
                }
                catch(HttpRequestException ex) when(ex.InnerException is SocketException {SocketErrorCode:SocketError.AccessDenied}){result="denied";}
                catch(Exception){}
                File.WriteAllText(role+label,result);
            }
        await Task.Delay(90);
    }
    return 0;
}
}
