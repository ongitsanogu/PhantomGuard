// SPDX-License-Identifier: GPL-3.0-only
using System.Diagnostics;
using System.Security.Cryptography;

namespace PhantomGuard.Guard;

public record ProbeResult(bool Access,bool Change,bool Cleaned,string Summary);

public static class Probe
{
    // The built-in helper reads only this temporary proof file.
    // The command-line parameter is a random identifier, never a path.
    public static bool ReadProbe(string root,string token)
    {
        if(!Guid.TryParseExact(token,"N",out _)) return false;
        string path=Path.Combine(root,"probe-"+token+".tmp");
        GuardPaths.ValidateFile(path);
        using var stream=File.OpenRead(path);
        return stream.Length==48 && stream.ReadByte()>=0;
    }

    public static async Task<ProbeResult> Run(string root, bool useChild=true)
    {
        GuardPaths.ValidateFolder(root);
        string token=Guid.NewGuid().ToString("N");
        string path=Path.Combine(root,"probe-"+token+".tmp");
        byte[] content=RandomNumberGenerator.GetBytes(48);
        var hash=SHA256.HashData(content);
        string id=LocalFile.WriteNew(path,content);
        bool read=false,changed=false,clean=false;
        try
        {
            var access=new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var modified=new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var watcher=new FileSystemWatcher(root,Path.GetFileName(path)) {NotifyFilter=NotifyFilters.LastWrite};
            watcher.Changed+=(_,_)=>modified.TrySetResult(true);
            watcher.EnableRaisingEvents=true;
            using (var signal=new AccessSignal(path,id,ok=>access.TrySetResult(ok)))
            {
                if(useChild)
                {
                    using var child=Process.Start(new ProcessStartInfo(Environment.ProcessPath!) {
                        UseShellExecute=false,CreateNoWindow=true,ArgumentList={"--read-test",token}
                    }) ?? throw new IOException("Could not start the test reader.");
                    await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(15)).ConfigureAwait(false);
                    if(child.ExitCode!=0) throw new IOException("Test reader could not open the marker.");
                }
                else if(!await Task.Run(()=>ReadProbe(root,token)).WaitAsync(TimeSpan.FromSeconds(6)).ConfigureAwait(false))
                    throw new IOException("Local probe failed.");
                read=await access.Task.WaitAsync(TimeSpan.FromSeconds(4)).ConfigureAwait(false);
            }
            File.SetLastWriteTimeUtc(path,DateTime.UtcNow.AddMinutes(-1));
            changed=await modified.Task.WaitAsync(TimeSpan.FromSeconds(4)).ConfigureAwait(false);
        }
        catch(Exception ex) when(ex is IOException or TimeoutException or UnauthorizedAccessException or System.ComponentModel.Win32Exception) { }
        finally
        {
            try
            {
                using(var fs=LocalFile.OpenExclusive(path)) LocalFile.RemoveVerified(fs,id,hash);
                clean=!File.Exists(path);
            }
            catch(Exception ex) when(ex is IOException or System.ComponentModel.Win32Exception or UnauthorizedAccessException) { }
        }
        return new(read,changed,clean,$"Access notification {Result(read)} • Change notification {Result(changed)} • Cleanup {Result(clean)}. No blocking or network test.");
    }
    static string Result(bool value) => value ? "passed" : "unverified";
}
