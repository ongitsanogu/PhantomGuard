// SPDX-License-Identifier: GPL-3.0-only
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;

namespace PhantomGuard.Guard;

public record ConnectionSummary(string App,int Local,int Other);

// An on-demand view of established TCP sessions owned by the signed-in desktop
// session. Never makes a connection, resolves a hostname or persists endpoints.
public static class Connections
{
    [DllImport("iphlpapi.dll")]
    static extern uint GetExtendedTcpTable(nint buffer,ref int bytes,bool sorted,int family,int table,uint reserved);

    static List<(int pid,bool loopback)> Read(int family)
    {
        bool v6=family==23;
        int stride=v6?56:24, size=0;
        var result=new List<(int,bool)>();
        uint status=GetExtendedTcpTable(0,ref size,false,family,5,0);
        if(status!=122) throw new Win32Exception((int)status);
        for(int attempt=0;attempt<3;attempt++)
        {
            if(size<4||size>32*1024*1024)throw new IOException("Unexpected TCP table size.");
            var buffer=Marshal.AllocHGlobal(size);
            try
            {
                status=GetExtendedTcpTable(buffer,ref size,false,family,5,0);
                if(status==122)continue;
                if(status!=0)throw new Win32Exception((int)status);
                int rows=Marshal.ReadInt32(buffer);
                if(rows<0||rows>(size-4)/stride)throw new IOException("Invalid TCP snapshot.");
                var address=new byte[v6?16:4];
                for(int n=0;n<rows;n++)
                {
                    nint row=buffer+4+n*stride;
                    if(Marshal.ReadInt32(row,v6?48:0)!=5)continue;
                    Marshal.Copy(row+(v6?24:12),address,0,address.Length);
                    result.Add((Marshal.ReadInt32(row,stride-4),IPAddress.IsLoopback(new IPAddress(address))));
                }
                return result;
            }
            finally {Marshal.FreeHGlobal(buffer);}
        }
        throw new IOException("Connections changed. Refresh to try again.");
    }
    internal static bool HasNonLoopback(int id)=>
        Read(2).Any(x=>x.pid==id&&!x.loopback)||
        (System.Net.Sockets.Socket.OSSupportsIPv6&&Read(23).Any(x=>x.pid==id&&!x.loopback));

    public static ConnectionSummary[] Snapshot()
    {
        using var self=Process.GetCurrentProcess();
        int session=self.SessionId;
        var entries=Read(2);
        if(System.Net.Sockets.Socket.OSSupportsIPv6)entries.AddRange(Read(23));
        var result=new List<ConnectionSummary>();
        foreach(var group in entries.GroupBy(x=>x.pid))
        {
            try
            {
                using var owner=Process.GetProcessById(group.Key);
                if(owner.SessionId!=session)continue;
                result.Add(new(owner.ProcessName,group.Count(x=>x.loopback),group.Count(x=>!x.loopback)));
            }
            catch(Exception e) when(e is ArgumentException or InvalidOperationException or Win32Exception or NotSupportedException) { }
        }
        return result.GroupBy(x=>x.App,StringComparer.OrdinalIgnoreCase)
            .Select(g=>new ConnectionSummary(g.Key,g.Sum(x=>x.Local),g.Sum(x=>x.Other)))
            .OrderByDescending(x=>x.Other+x.Local).ToArray();
    }
}
