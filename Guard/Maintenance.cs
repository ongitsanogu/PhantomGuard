// SPDX-License-Identifier: GPL-3.0-only
namespace PhantomGuard.Guard;

public sealed partial class GuardSession
{
    Task<ProtectionCheck>? exercise;
    Task<Health>? health;
    int requestHealth;
    string CheckPath=>Path.Combine(Root,"last-check.json");
    public ProtectionCheck? LastCheck {get;private set;}
    public bool Checking=>exercise is {IsCompleted:false};
    public DateTimeOffset? LastMaintenance {get;private set;}

    void ReadLastCheck()
    {
        try
        {
            var prior=LocalData.Read<ProtectionCheck?>(CheckPath,null);
            if(prior?.Sensor!=null&&prior.When<=DateTimeOffset.UtcNow)LastCheck=prior;
        }
        catch(Exception){ /* A missing or unreadable result is never a pass. */ }
    }

    public Task<ProtectionCheck> Exercise(bool scheduled=false)
    {
        lock(gate)
        {
            ObjectDisposedException.ThrowIf(disposed,this);
            if(exercise is {IsCompleted:false})return exercise;
            var options=Settings;
            bool full=options.Mode!=Preset.Observe&&(!scheduled||options.CanQuarantine);
            exercise=Task.Run(async ()=>{
                string home=Root;
                if(fixture&&GuardPaths.IsUnder(home,AppContext.BaseDirectory))
                    home=Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,".."));
                var result=await ProtectionExercise.Run(home,!fixture,full,scheduled).ConfigureAwait(false);
                lock(gate)
                {
                    if(disposed)return result;
                    LastCheck=result;
                    try {LocalData.Save(CheckPath,result);}
                    catch(Exception){Log(Kind.System,Level.Review,"Check result not saved","Check the free space in your Windows profile.");}
                    Log(Kind.Test,result.Passed?Level.Info:Level.Review,
                        result.Passed?"Protection test passed":"Protection test needs review",result.Summary);
                }
                Changed?.Invoke();
                return result;
            });
            return exercise;
        }
    }

    public async Task RefreshHealth()
    {
        Task<Health> check;
        lock(gate)
        {
            if(fixture||disposed)return;
            if(health==null||health.IsCompleted)health=Task.Run(Defender.Status);
            check=health;
        }
        Health state;
        try {state=await check.WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);}
        catch(Exception){state=new(null,"Status unavailable",DateTimeOffset.Now);}
        lock(gate)
        {
            if(disposed||health!=check)return;
            var previous=Antivirus;
            Antivirus=state;
            if(Settings.Active&&state.RealTime==false&&previous.RealTime!=false)
                Log(Kind.Defender,Level.Warning,"Defender real-time protection is off","Review your antivirus in Windows Security. File monitoring can miss running threats.");
            if(Settings.Active&&state.Outdated&&!previous.Outdated)
                Log(Kind.Defender,Level.Review,"Review Defender updates","Security intelligence appears to be at least seven days old. Check for updates in Windows Security.");
        }
        Changed?.Invoke();
    }

    void RecoverSources(DateTimeOffset now)
    {
        if(now<nextRecovery)return;
        nextRecovery=now.AddMinutes(1);
        bool changed=false;
        if(Settings.Decoys.Length>0)
        {
            if(!Markers.StillWatching())
            {
                StartSource(()=>Markers.Start(Settings),"Decoy monitor");
                changed=true;
            }
            if(Settings.RepairDecoys&&Settings.Mode!=Preset.Observe&&Markers.MissingOwned())
            {
                int before=Markers.States.Count(s=>s.Armed);
                StartSource(()=>Markers.RepairMissing(Settings),"Decoy monitor");
                int restored=Markers.States.Count(s=>s.Armed)-before;
                if(restored>0)Log(Kind.Decoy,Level.Info,"Missing decoys restored",$"{restored} more files are now watched. Existing files were left alone.");
                changed=true;
            }
        }
        if(Settings.Downloads&&HasFolder)
        {
            if(downloads?.StillWatching()!=true)
            {
                StartDownloads();
                if(DownloadEvents)Log(Kind.Download,Level.Info,"Download checks restored","The Downloads monitor is back online.");
                changed=true;
            }
            else if(Settings.CatchUp&&Downloads is {Waiting:0,Searching:false} progress&&
                (progress.LastSweep==null||now-progress.LastSweep>=TimeSpan.FromMinutes(progress.Partial?2:30)))
                CheckMissingDownloads();
        }
        if(!fixture)
        {
            if(now>=nextWindows)
            {
                nextWindows=now.AddMinutes(10);
                if(Settings.DefenderWatch&&!DefenderEvents||Settings.Audit&&!AuditEvents)
                {
                    StartWindows();
                    changed=true;
                }
            }
            else if(changed&&Settings.Audit)StartWindows();
        }
        if(changed)Changed?.Invoke();
    }

    void CheckMissingDownloads()=>downloads?.Sweep();

    internal async Task Maintain(DateTimeOffset now)
    {
        if(disposed||Interlocked.Exchange(ref refresh,1)!=0)return;
        try
        {
            bool checkHealth,runExercise;
            lock(gate)
            {
                if(disposed||!Settings.Configured)return;
                ExpireSelections(now);
                if(!Settings.Active&&Settings.ResumeAt is {} until&&now>=until)
                {
                    Configure(Settings with {Monitoring=true,ResumeAt=null});
                    Log(Kind.System,Level.Info,"Monitoring resumed","The scheduled pause has ended.");
                    Changed?.Invoke();
                }
                if(!Settings.Active)return;
                if(!fixture&&Settings.StartupWatch&&now>=nextLogin)
                {
                    nextLogin=now.AddSeconds(Settings.LoginSeconds);
                    bool prior=LoginEvents;
                    signals.CheckLogin(Settings.Mode);
                    if(prior!=LoginEvents)Changed?.Invoke();
                }
                RecoverSources(now);
                if(now>=nextPrune)
                {
                    nextPrune=now.AddDays(1);
                    try {Events.Prune(Settings.Days);}
                    catch(IOException){writeError=true;nextPrune=now.AddMinutes(15);}
                    if(Markers.States.Any(s=>!s.Armed&&s.Note!="Rearming"&&s.Note!="Verifying change"))
                        Log(Kind.Decoy,Level.Review,"Check decoy coverage","One or more markers may be unavailable.");
                }
                checkHealth=Interlocked.Exchange(ref requestHealth,0)!=0||now>=nextHealth;
                if(checkHealth)nextHealth=now.AddMinutes(15);
                runExercise=Settings.DailyTest&&
                    (LastCheck==null||now-LastCheck.When>=TimeSpan.FromDays(1)||now<LastCheck.When.AddMinutes(-5)||
                    Settings.CanQuarantine&&LastCheck.Held==null);
                LastMaintenance=now;
            }
            if(checkHealth)await RefreshHealth().ConfigureAwait(false);
            if(runExercise&&Settings.Active&&Settings.DailyTest&&!disposed)
                await Exercise(true).ConfigureAwait(false);
            lock(gate)
            {
                if(issues.ContainsKey("Maintenance")){SetIssue("Maintenance",null);Changed?.Invoke();}
            }
        }
        catch(Exception)
        {
            lock(gate)
            {
                if(disposed||issues.ContainsKey("Maintenance"))return;
                SetIssue("Maintenance",MaintenanceIssue);
                Log(Kind.System,Level.Review,"Health check interrupted",MaintenanceIssue);
                Changed?.Invoke();
            }
        }
        finally {Volatile.Write(ref refresh,0);}
    }
    const string MaintenanceIssue="Automatic checks were interrupted. Review Protection. PhantomGuard will retry.";
}
