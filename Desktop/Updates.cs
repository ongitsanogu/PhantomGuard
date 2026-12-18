// SPDX-License-Identifier: GPL-3.0-only
using System.Diagnostics;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using PhantomGuard.Guard;
using static PhantomGuard.Desktop.Ui;

namespace PhantomGuard.Desktop;

internal sealed record UpdateState(bool Automatic=true,DateTimeOffset? LastAttempt=null,
    DateTimeOffset? LastSuccess=null,ReleaseAsset? Available=null)
{
    internal bool Due(DateTimeOffset now)=>Automatic&&(LastAttempt==null||LastAttempt>now||now-LastAttempt>=TimeSpan.FromDays(1));
    internal static UpdateState Read(string path)
    {
        if(!File.Exists(path))return new();
        GuardPaths.ValidateFile(path);
        using var source=File.OpenRead(path);
        if(source.Length>8192)throw new InvalidDataException();
        return JsonSerializer.Deserialize<UpdateState>(source)??throw new InvalidDataException();
    }
    internal void Save(string path)
    {
        GuardPaths.ValidateFolder(Path.GetDirectoryName(path)!);
        var temp=path+"."+Guid.NewGuid().ToString("N");
        using(var stream=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None))
            JsonSerializer.Serialize(stream,this);
        File.Move(temp,path,true);
    }
}

internal sealed partial class GuardApp
{
    readonly DispatcherTimer updateTimer=new(DispatcherPriority.Background){Interval=TimeSpan.FromSeconds(15)};
    readonly CancellationTokenSource stopUpdates=new();
    CancellationTokenSource? checking;
    internal UpdateState Updates {get;private set;}=new();
    internal string? UpdateNote {get;private set;}
    internal bool Checking=>checking!=null;
    string UpdateFile=>Path.Combine(session.Root,"updates-v1.json");
    static string Package=>UpdateInstall.IsMsi?UpdateFeed.Msi:UpdateFeed.Portable;

    void BeginUpdates()
    {
        try
        {
            Updates=UpdateState.Read(UpdateFile);
            if(Updates.Available is {} saved)
            {
                using var key=UpdateFeed.PublicKey();
                if(!saved.Authentic(key)||saved.Name!=Package||ReleaseVersion.Parse(saved.Tag) is not {} candidate||
                    candidate.CompareTo(ReleaseVersion.Parse(UpdateFeed.Current)!.Value)<=0)
                    Updates=Updates with {Available=null,LastAttempt=null,LastSuccess=null};
            }
            if(Updates.LastAttempt!=Updates.LastSuccess)UpdateNote="The last check could not verify a release.";
        }
        catch(Exception)
        {
            Updates=new(false);
            UpdateNote="Update settings could not be read. Automatic checks are off.";
        }
        updateTimer.Tick+=UpdateTick;
        updateTimer.Start();
        _=Task.Run(UpdateInstall.RetireDownloads);
    }
    void EndUpdates()
    {
        updateTimer.Stop();
        stopUpdates.Cancel();
    }
    void UpdateTick(object? sender,EventArgs e)
    {
        updateTimer.Interval=TimeSpan.FromMinutes(15);
        if(session.Settings.Configured&&!session.RecoveryNeeded&&Updates.Due(DateTimeOffset.UtcNow))CheckUpdates();
    }
    internal void SetAutomatic(bool enabled)
    {
        var next=Updates with {Automatic=enabled};
        next.Save(UpdateFile);
        Updates=next;
        if(!enabled)checking?.Cancel();
        else if(Updates.Due(DateTimeOffset.UtcNow))CheckUpdates();
    }
    internal async void CheckUpdates()
    {
        if(Checking||exiting||!updateTimer.IsEnabled||dashboard?.Busy==true)return;
        using var cancel=CancellationTokenSource.CreateLinkedTokenSource(stopUpdates.Token);
        checking=cancel;
        dashboard?.UpdateChanged();
        var now=DateTimeOffset.UtcNow;
        Updates=Updates with {LastAttempt=now};
        try
        {
            var offer=await Task.Run(()=>UpdateFeed.Check(Package,cancel.Token));
            cancel.Token.ThrowIfCancellationRequested();
            Updates=Updates with {LastSuccess=now,Available=offer};
            UpdateNote=null;
        }
        catch(Exception)
        {
            UpdateNote=cancel.IsCancellationRequested?"Check cancelled.":"Couldn’t verify a release. Check your connection and try again.";
        }
        finally
        {
            checking=null;
            if(!exiting)
            {
                try{Updates.Save(UpdateFile);}
                catch(Exception){UpdateNote="Could not save the update status.";}
                dashboard?.UpdateChanged();
            }
        }
    }
}

internal sealed partial class MainWindow
{
    static GuardApp AppUpdates=>(GuardApp)Application.Current;
    Border? updateNotice;
    internal void UpdateChanged()
    {
        if(closed)return;
        if(current==PageKind.Settings&&CanNavigate)Render(false);
        if(current==PageKind.Overview&&updateNotice!=null)PopulateBanner(updateNotice);
    }
    Border UpdateBanner()
    {
        updateNotice=new Border();
        PopulateBanner(updateNotice);
        return updateNotice;
    }
    void PopulateBanner(Border slot)
    {
        if(AppUpdates.Updates.Available is not {} release){slot.Child=null;return;}
        slot.Child=Card(Pair(TitlePair("Update available",release.Tag+" is ready to download."),
            ActionButton("Review update",()=>Navigate(PageKind.Settings),"right",bare:true,color:Lavender)),14).Space(t:14);
    }
    Border UpdateCard()
    {
        var app=AppUpdates;
        var state=app.Updates;
        string status=app.Checking?"Checking GitHub…":app.UpdateNote??
            (state.Available!=null?"Available   "+state.Available.Tag:
                state.LastSuccess is {} when?"Up to date at last check   /   "+when.LocalDateTime.ToString("g"):"No completed check yet.");
        var actions=new WrapPanel();
        if(state.Available is {} release&&!app.Checking)
            actions.Children.Add(ActionButton("Download and install",()=>ConfirmUpdate(release),primary:true).Space(r:8,t:6));
        var check=ActionButton("Check for updates",app.CheckUpdates,"refresh");
        check.IsEnabled=!app.Checking;
        actions.Children.Add(check.Space(r:8,t:6));
        actions.Children.Add(ActionButton("View releases",()=>{
            try{Process.Start(new ProcessStartInfo(UpdateFeed.Releases){UseShellExecute=true})?.Dispose();}
            catch(Exception){Modal("Open releases",UpdateFeed.Releases);}
        },bare:true,color:Lavender).Space(t:6));
        return Card(Stack(Pair(Text("Updates",17,White,true),Text(UpdateFeed.Current,13,Dim)),
            Setting("refresh","Automatic checks","Check GitHub once a day while running, including in the tray. You choose when to download.",
                Switch(state.Automatic,"Automatic checks",on=>{
                    try{app.SetAutomatic(on);Render(false);}
                    catch(Exception){Modal("Could not save update settings","Check your profile folder permissions.");}
                })).Space(t:12,b:12),
            Rule(),Text(status,14,state.Available!=null?Lavender:Dim,false,true).Space(t:12),actions.Space(t:5)));
    }
    CancellationTokenSource? downloading;
    void ConfirmUpdate(ReleaseAsset offer)
    {
        bool portable=offer.Name==UpdateFeed.Portable;
        Modal("Install "+offer.Tag+"?",(portable?
            "The portable copy will close and restart in place. Your previous version will stay in a backup folder.":
            "PhantomGuard will close and open Windows Installer. Finish setup, then reopen PhantomGuard from Start.")+
            " Monitoring pauses while the app is closed. Your profile and quarantine stay in place.",
            Stack(Text($"{offer.Name}   /   {offer.Size/1048576d:F1} MiB",14,White,true,true),
                Text("The app verifies the release signature and SHA-256 before installation. Windows may show an unknown publisher.",13,Dim,false,true).Space(t:10)),
            "Install update",()=>InstallUpdate(offer),"Cancel");
    }
    bool CanInstall()=>!session.Response.Held&&!session.Response.Armed&&!Recovery.Pending&&!session.RecoveryNeeded;
    async void InstallUpdate(ReleaseAsset offer)
    {
        if(working||!CanInstall()||AppUpdates.Updates.Available!=offer)
        {
            Modal("Update paused","Finish incident review and stop response in Protection, then check for updates again.");
            return;
        }
        using var token=new CancellationTokenSource();
        downloading=token;
        working=true;
        Modal("Downloading update","Verifying the signed GitHub package. Monitoring continues.",
            ActionButton("Cancel download",()=>downloading?.Cancel()));
        try
        {
            string folder=await Task.Run(()=>UpdateInstall.Prepare(offer,token.Token));
            token.Token.ThrowIfCancellationRequested();
            if(!CanInstall()||AppUpdates.Updates.Available!=offer)throw new IOException("The session changed. Review protection before updating.");
            downloading=null;
            Modal("Preparing update","Please keep this window open.");
            await Task.Run(()=>UpdateInstall.Launch(folder,offer));
            working=false;
            Dismiss();
            quit();
        }
        catch(Exception ex)
        {
            working=false;
            Dismiss();
            if(ex is OperationCanceledException&&token.IsCancellationRequested)Toast("Update cancelled");
            else Modal("Update incomplete",ex is IOException?ex.Message:
                "The update could not be verified or started. Check your connection and try again. This copy remains open.");
        }
        finally{downloading=null;}
    }
}
