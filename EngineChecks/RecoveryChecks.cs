// SPDX-License-Identifier: GPL-3.0-only
using PhantomGuard.Guard;
using System.Runtime.InteropServices;

internal static class RecoveryChecks
{
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl,CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern int sqlite3_open16(string filename,out nint db);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl,ExactSpelling=true)]
    static extern int sqlite3_exec(nint db,[MarshalAs(UnmanagedType.LPUTF8Str)] string sql,nint callback,nint parameter,nint error);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)]
    static extern int sqlite3_close(nint db);

    static void Legacy(string file)
    {
        if(Path.Exists(file))throw new IOException("Fixture already exists.");
        if(sqlite3_open16(file,out nint db)!=0)throw new IOException("Fixture could not be opened.");
        try
        {
            // Fixed schema and a self-contained, historical entry from 0.9.4.
            const string sample="""
            CREATE TABLE events(seq INTEGER PRIMARY KEY,stamp INTEGER NOT NULL,body TEXT NOT NULL);
            INSERT INTO events(stamp,body) VALUES(strftime('%s','now'), '{"When":"2026-01-01T10:00:00+00:00","Kind":2,"Level":1,"Title":"Existing activity","Detail":"Synthetic upgrade fixture"}');
            """;
            if(sqlite3_exec(db,sample,0,0,0)!=0)throw new IOException("Legacy schema failed.");
        }
        finally {sqlite3_close(db);}
    }

    internal static void Run(Action<bool,string> require)
    {
        var root=Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,"..","recovery-"+Guid.NewGuid().ToString("N")));
        var dir=Path.Combine(root,"Downloads");
        Directory.CreateDirectory(dir);
        string config=Path.Combine(root,"preferences.json"),manifest=Path.Combine(root,"markers.json");
        SignIns(Path.Combine(root,"signin"),require);
        var old="""{"Configured":true,"Monitoring":true,"Mode":"Strict","StartWithWindows":false,"StartupChosen":true,"WarningsOnly":true,"MinimalHistory":true,"Decoys":["Notes"],"Downloads":true,"AutoQuarantine":true,"Days":90}""";
        File.WriteAllText(config,old);
        Legacy(Path.Combine(root,"events.sqlite"));
        var prior=new Vault(root,dir);
        var file=Path.Combine(dir,"previous.txt");
        File.WriteAllText(file,"previous hold");
        var selected=FileReview.Read(file,prior,(_,_)=>BufferVerdict.NoDetection);
        prior.Isolate(selected.File);
        using(var session=new GuardSession(root,true,dir))
        {
            require(!session.RecoveryNeeded&&!session.StorageFault&&session.Settings is {Configured:true,Mode:Preset.Strict,Days:90,
                Automatic:false,DailyTest:false,CanQuarantine:true,RepairDecoys:false,InspectArchives:false,CatchUp:false,
                MinimalHistory:true,WarningsOnly:true,WantsStartup:false},"0.9.4 preferences retain consent without enabling new checks");
            require(session.Events.Read().Single() is {NeedsReview:false,Event.Title:"Existing activity"}&&session.Events.Summary().Pending==0,
                "three-column activity migrates without inventing outstanding alerts");
            session.Log(Kind.System,Level.Warning,"Test warning","fixture");
            require(session.Events.Read().Count==2&&session.Events.Summary().Urgent==1,"new review state coexists with migrated history");
            session.Begin();
            require(session.Markers.Owned==1&&session.DownloadEvents&&!session.Downloads.Searching,"upgrade starts the existing monitors only");
            require(session.Vault.Items().Single().MatchCopies&&session.Vault.Matches(selected.File.Digest!)==true,
                "original manual rule reopens under the same Windows account");
            session.Configure(session.Settings with {Monitoring=false});
            session.Vault.Resolve(session.Vault.Items().Single(),true);
            require(File.ReadAllText(file)=="previous hold","retained encrypted fixture restores after settings migration");
        }
        using(var resumed=new GuardSession(root,true,dir))
        {
            require(resumed.Events.Summary().Pending==1&&!resumed.Settings.Active,"pending review and pause persist across migration");
        }

        const string broken="{unreadable configuration";
        File.WriteAllText(config,broken);
        using(var damaged=new GuardSession(root,true,dir))
        {
            damaged.Begin();
            require(damaged.RecoveryNeeded&&!damaged.Settings.Active&&!damaged.Settings.WantsStartup&&damaged.Settings.MinimalHistory&&
                damaged.Markers.States.Length==0&&!damaged.DownloadEvents,"unreadable settings open in recovery without activating any monitor");
            require(File.ReadAllText(config)==broken&&!Directory.EnumerateFiles(root,"*.backup").Any(),"opening recovery leaves the original in place");
            try {damaged.Configure(damaged.Settings with {Motion=false});throw new Exception("Recovery allowed an unrelated save.");}
            catch(InvalidOperationException){ }
            require(File.ReadAllText(config)==broken,"a cosmetic change cannot replace unreadable settings");
            damaged.Configure(damaged.Settings.WithAutomation() with {Decoys=[Bait.Notes],DailyTest=false});
            require(!damaged.RecoveryNeeded&&damaged.Settings.Active&&damaged.DownloadEvents&&
                File.ReadAllText(Directory.EnumerateFiles(root,"preferences.json.*.backup").Single())==broken,
                "explicit setup backs up the old settings and starts monitoring");
        }
        string marker=Path.Combine(GuardPaths.Folder(Location.Private,root),Decoys.FileName(Bait.Notes));
        var contents=File.ReadAllBytes(marker);
        File.WriteAllText(manifest,"null");
        using(var damaged=new GuardSession(root,true,dir))
        {
            damaged.Begin();
            require(damaged.RecoveryNeeded&&!damaged.Settings.Active&&damaged.Markers.Owned==0,"damaged inventory cannot confer ownership");
            damaged.Configure(damaged.Settings with {Configured=true,Monitoring=true,StartWithWindows=false});
            require(!damaged.RecoveryNeeded&&damaged.Markers.States.Single().Note=="Existing file left alone"&&
                File.ReadAllBytes(marker).SequenceEqual(contents)&&File.ReadAllText(Directory.EnumerateFiles(root,"markers.json.*.backup").Single())=="null",
                "unverified marker stays intact during recovery");
            damaged.Reset();
            require(File.Exists(marker)&&File.ReadAllBytes(marker).SequenceEqual(contents),"reset never claims preexisting files");
        }
        File.WriteAllText(config,"null");
        using(var damaged=new GuardSession(root,true,dir))
        {
            File.WriteAllText(config,old);
            try {damaged.Configure(damaged.Settings.WithAutomation());throw new Exception("Concurrent repair was overwritten.");}
            catch(IOException){ }
            require(File.ReadAllText(config)==old&&!damaged.Settings.Active,"concurrent settings repair must be reloaded before any action");
        }

        var other=Path.Combine(root,"log");
        Directory.CreateDirectory(other);
        var invalid=Path.Combine(other,"events.sqlite");
        File.WriteAllText(invalid,"unreadable activity record");
        using(var session=new GuardSession(other,true))
        {
            session.Log(Kind.System,Level.Warning,"Warning","test");
            require(session.StorageFault&&session.Events.Temporary&&session.Events.Summary().Urgent==1,
                "a broken SQLite file falls back to visibly temporary activity");
            session.ClearHistory();
            require(session.Events.Read().Count==0&&File.ReadAllText(invalid)=="unreadable activity record",
                "clearing temporary activity leaves original history unchanged");
        }
    }

    static void SignIns(string test,Action<bool,string> require)
    {
        Directory.CreateDirectory(test);
        string index=Path.Combine(test,"signin-index.json");
        var saved=DateTimeOffset.UtcNow;
        var apps=new Dictionary<string,string>{{"Run/Old app","example metadata one"}};
        var first=new SignInIndex(test).Check(apps,saved);
        require(first is {Count:0,Unavailable:false}&&File.Exists(index),"first sign-in inventory does not imply a change");
        string data=File.ReadAllText(index);
        require(!data.Contains("Old app")&&!data.Contains("example metadata")&&!data.Contains(test),"sign-in receipts contain no original names or paths");
        require(new SignInIndex(test).Check(apps,saved.AddMinutes(2)) is {Count:0,Unavailable:false},"unchanged sign-in apps after a restart");
        apps["Run/Old app"]="changed";
        apps["RunOnce/New app"]="example metadata two";
        var diff=new SignInIndex(test).Check(apps,saved.AddMinutes(3));
        require(diff.Count==2&&!diff.Unavailable&&diff.First=="Run/Old app","added and changed startup records found after restart");
        apps.Remove("Run/Old app");
        require(new SignInIndex(test).Check(apps,saved.AddMinutes(4)).Count==0,"removed startup records do not trigger a new-app alert");
        apps["Run/Unrelated"]="new metadata";
        require(new SignInIndex(test).Check(apps,saved.AddDays(8)).Count==0,"outdated sign-in baselines are never compared");
        SignInIndex.Clear(test);
        require(LocalData.Read<SignInIndex.Snapshot?>(index,null)?.Entries.Length==0,"turning off comparison removes sign-in fingerprints");
        File.WriteAllText(index,"invalid json");
        require(new SignInIndex(test).Check(apps,saved).Unavailable,"unreadable sign-in history cannot invent an alert");
    }
}
