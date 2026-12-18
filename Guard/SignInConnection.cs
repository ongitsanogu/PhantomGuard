// SPDX-License-Identifier: GPL-3.0-only
using System.Diagnostics;

namespace PhantomGuard.Guard;

// A direct Run target can be compared with the image of a live process.
// Never interpret arguments, expand variables or follow a shortcut.
internal static class SignInConnection
{
    internal static string? Target(string command)
    {
        if(command.Length>=2&&command[0]=='"'&&command[^1]=='"')command=command[1..^1];
        else if(command.Any(char.IsWhiteSpace))return null;
        return command.Length<=260&&!command.Contains('%')&&LaunchEvidence.DirectExe(command)?command:null;
    }

    internal static bool Matches(string path,Func<ReaderId?> identify,Func<int,bool> connected)
    {
        try
        {
            var before=identify();
            return before is {Pid:>4,Started:>0}&&string.Equals(before.Image,path,StringComparison.OrdinalIgnoreCase)&&
                connected(before.Pid)&&identify()==before;
        }
        catch(Exception){return false;}
    }

    internal static bool Observed(string path)
    {
        try
        {
            using var self=Process.GetCurrentProcess();
            var apps=Process.GetProcessesByName(Path.GetFileNameWithoutExtension(path));
            try
            {
                if(apps.Length!=1||apps[0].Id==self.Id)return false;
                var app=apps[0];
                ReaderId? Identify()
                {
                    if(app.HasExited||app.SessionId!=self.SessionId||app.MainModule?.FileName is not string image)return null;
                    var id=new ReaderId(app.Id,app.StartTime.ToUniversalTime().Ticks,image);
                    return app.HasExited?null:id;
                }
                return Matches(path,Identify,Connections.HasNonLoopback);
            }
            finally{foreach(var app in apps)app.Dispose();}
        }
        catch(Exception){return false;}
    }
}
