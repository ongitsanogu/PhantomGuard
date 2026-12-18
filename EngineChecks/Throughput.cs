// SPDX-License-Identifier: GPL-3.0-only
using PhantomGuard.Guard;
using System.Collections.Concurrent;
using System.Diagnostics;

internal static class Throughput
{
    // One bounded local exercise with inert generated data. The provider is a
    // fixture so the timing is for the queue, local review and file operations.
    internal static async Task<int> Run()
    {
        var root=Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,"..","throughput-"+Guid.NewGuid().ToString("N")));
        var inbox=Path.Combine(root,"Downloads");
        Directory.CreateDirectory(inbox);
        var chosen=new ConcurrentQueue<DownloadReport>();
        var latency=new ConcurrentQueue<long>();
        var submitted=new ConcurrentDictionary<string,long>();
        var vault=new Vault(root,inbox);
        using var ledger=new Journal(root);
        using var self=Process.GetCurrentProcess();
        using var watch=new DownloadWatch(inbox,(_,_,title,_)=>Console.WriteLine(title),
            static (_,_)=>BufferVerdict.NoDetection,vault,()=>true,ledger,true,report=>{
                if(submitted.TryGetValue(report.Name,out long started))
                    latency.Enqueue(Environment.TickCount64-started);
                ledger.Add(new Entry(DateTimeOffset.Now,Kind.Download,report.Priority,report.Title,report.Summary,Download:report));
                chosen.Enqueue(report);
            });
        void Report(string label)
        {
            self.Refresh();
            Console.WriteLine($"{label} | working set {self.WorkingSet64/1048576d:F1} MiB | private {self.PrivateMemorySize64/1048576d:F1} MiB | CPU time {self.TotalProcessorTime.TotalSeconds:F2}s");
        }
        void Create(string name,int size)
        {
            // Complete files are renamed once. No external files are accepted.
            string temp=Path.Combine(inbox,Guid.NewGuid().ToString("N")+".part");
            using(var output=File.Open(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None))
            {
                output.Write("Harmless, synthetic PhantomGuard load check"u8);
                output.SetLength(size);
            }
            submitted[name]=Environment.TickCount64;
            File.Move(temp,Path.Combine(inbox,name),false);
        }
        async Task Drain(int expected)
        {
            using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(90));
            while(watch.Progress.Searching||watch.Progress.Waiting>0||chosen.Count<expected)
                await Task.Delay(20,timeout.Token);
        }
        Report("Before load");
        watch.Start();
        await Drain(0);
        Create("first.exe",2048);
        await Drain(1);
        Console.WriteLine($"First notification to report {latency.First()} ms");
        for(int i=0;i<32;i++)Create($"batch-{i}.msi",32768);
        await Drain(33);
        Console.WriteLine($"32 simultaneous arrivals | median {latency.Skip(1).Order().ElementAt(15)} ms | last {latency.Skip(1).Max()} ms");
        Report("After small files");
        long baseline=self.PrivateMemorySize64;
        Create("limit.exe",Vault.Limit);
        await Drain(34);
        Create("oversized.exe",Vault.Limit+1);
        await Drain(35);
        if(chosen.Count!=35||chosen.Count(r=>r.Result==DownloadResult.Checked)!=34||
            chosen.Last().Result!=DownloadResult.NotChecked||!File.Exists(Path.Combine(inbox,"oversized.exe")))return 1;
        Console.WriteLine($"32 MiB to report {latency.ElementAt(33)} ms | over-limit skipped and retained");
        Report("After large check");
        watch.Dispose();
        await Task.Delay(12000);
        Report("After 12s idle");
        if(self.PrivateMemorySize64-baseline>24L*1024*1024)return 1;
        Console.WriteLine("PASS: 35 generated downloads, byte limit, timing and no unintended holds.");
        return 0;
    }
}
