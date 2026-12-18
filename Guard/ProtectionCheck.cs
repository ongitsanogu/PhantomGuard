// SPDX-License-Identifier: GPL-3.0-only
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

namespace PhantomGuard.Guard;

public sealed record ProtectionCheck(DateTimeOffset When,bool Scheduled,ProbeResult Sensor,
    bool? Watched,bool? Held,bool? Restored,bool Cleaned,long ElapsedMs)
{
    [JsonIgnore] public bool Passed=>Sensor.Access&&Sensor.Change&&Cleaned&&
        (Watched==null||Watched==true&&Held==true&&Restored==true);
    [JsonIgnore] public string Summary=>(Scheduled?"Daily check. ":"Manual check. ")+
        "File access "+Note(Sensor.Access)+", change "+Note(Sensor.Change)+", download monitor "+Note(Watched)+
        ", quarantine "+Note(Held)+", restore "+Note(Restored)+", cleanup "+Note(Cleaned)+". "+
        "Only temporary test files were used. No real malware or app blocking was tested.";
    static string Note(bool? value)=>value switch {true=>"passed",false=>"unverified",_=>"skipped"};
}

internal static class ProtectionExercise
{
    internal static async Task<ProtectionCheck> Run(string root,bool child,bool includeVault,bool scheduled)
    {
        long start=Environment.TickCount64;
        ProbeResult sensor;
        try {sensor=await Probe.Run(root,child).ConfigureAwait(false);}
        catch(Exception){sensor=new(false,false,false,"Temporary marker check failed.");}
        bool? watched=null,held=null,restored=null;
        bool clean=sensor.Cleaned;
        if(includeVault)
        {
            var result=await CheckDownload(root).ConfigureAwait(false);
            watched=result.Watched;
            held=result.Held;
            restored=result.Restored;
            clean&=result.Cleaned;
        }
        return new(DateTimeOffset.Now,scheduled,sensor,watched,held,restored,clean,Environment.TickCount64-start);
    }

    // Only the random proof text can trigger the fixture verdict. This exercises
    // the real watcher, protection envelope and restore path in a separate vault.
    // It never reads a real download or sends anything to an antivirus provider.
    static async Task<(bool Watched,bool Held,bool Restored,bool Cleaned)> CheckDownload(string root)
    {
        string token=Guid.NewGuid().ToString("N");
        string home=Path.Combine(root,"check-"+token);
        string inbox=Path.Combine(home,"Inbox");
        string name="proof-"+token+".msi";
        string proof=Path.Combine(inbox,name);
        byte[] content=Encoding.ASCII.GetBytes("PhantomGuard local self-test, inert text "+token);
        bool watched=false,held=false,restored=false,clean=false;
        string? identity=null;
        if(Path.Exists(home))return (false,false,false,false);
        try
        {
            GuardPaths.EnsureFolder(home);
            GuardPaths.EnsureFolder(inbox);
            var vault=new Vault(home,inbox);
            var decision=new TaskCompletionSource<DownloadReport>(TaskCreationOptions.RunContinuationsAsynchronously);
            BufferVerdict Synthetic(byte[] bytes,string file)=>file==name&&bytes.AsSpan().SequenceEqual(content)
                ?BufferVerdict.Malware:BufferVerdict.NoDetection;
            using(var watcher=new DownloadWatch(inbox,(_,_,_,_)=>{},Synthetic,vault,()=>true,
                publishResult:result=>{if(result.Name==name)decision.TrySetResult(result);}))
            {
                watcher.Start();
                identity=LocalFile.WriteNew(proof,content);
                var outcome=await decision.Task.WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
                watched=true;
                held=outcome.Result==DownloadResult.Held&&!File.Exists(proof);
            }
            if(held)
            {
                var item=vault.Items().Single();
                if(!item.IsReadable||item.Name!=name||item.Size!=content.Length)throw new IOException();
                vault.Resolve(item,true);
                using var input=LocalFile.OpenExclusive(proof);
                identity=LocalFile.Id(input.SafeFileHandle);
                restored=input.Length==content.Length&&CryptographicOperations.FixedTimeEquals(SHA256.HashData(input),SHA256.HashData(content));
            }
        }
        catch(Exception){ /* Keep failures separate from the sensor result. */ }
        finally
        {
            try
            {
                if(identity!=null&&File.Exists(proof))
                {
                    using var input=LocalFile.OpenExclusive(proof);
                    if(input.Length==content.Length)LocalFile.RemoveVerified(input,identity,SHA256.HashData(content));
                }
                // Never recursively delete a folder, even a random fixture.
                foreach(var dir in new[]{inbox,Path.Combine(home,"Isolated"),home})
                    if(Directory.Exists(dir)){GuardPaths.ValidateFolder(dir);Directory.Delete(dir,false);}
                clean=!Path.Exists(home);
            }
            catch(Exception){clean=false;}
        }
        return (watched,held,restored,clean);
    }
}
