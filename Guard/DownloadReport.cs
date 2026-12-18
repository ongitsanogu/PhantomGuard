// SPDX-License-Identifier: GPL-3.0-only
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

namespace PhantomGuard.Guard;

public enum DownloadResult { Checked, Review, NotChecked, Flagged, Held, HoldFailed, WindowsBlock }

// Only the basename and human-readable evidence go into Activity. File selection
// is short-lived and stays out of JSON, diagnostics and the catch-up index.
public sealed record DownloadReport(string Name,long? Bytes,string Provider,string Reason,
    DownloadResult Result,bool CatchUp,long ElapsedMs)
{
    [JsonIgnore] public Candidate? Selection {get;init;}
    internal const string ProcessScope="Running app  Not assessed. File quarantine cannot stop an app or disconnect it.";
    [JsonIgnore] public string RunningApp=>ProcessScope;
    [JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] public string? Signature {get;init;}
    [JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingDefault)] public bool LocalWarning {get;init;}
    // Only a signature advisory on its own is routine. Older reports also
    // store this exact reason. Never mute additional findings on an unsigned file.
    [JsonIgnore] public bool SignatureOnly
    {
        get
        {
            if(Result is not (DownloadResult.Review or DownloadResult.NotChecked)||
               Provider is not ("No detection" or "Unavailable"))return false;
            var note=Signature switch
            {
                "No embedded signature"=>WindowsFileEvidence.Describe(0x800B0100).Caution,
                "Unverified offline"=>WindowsFileEvidence.Describe(1).Caution,
                _=>null
            };
            return note!=null&&(Reason==note||Reason==NoProvider+" "+note);
        }
    }
    internal const string NoProvider="The Windows antivirus provider did not return a result.";
    [JsonIgnore] public Level Priority=>Result switch
    {
        DownloadResult.Checked=>Level.Info,
        _ when SignatureOnly=>Level.Info,
        DownloadResult.NotChecked when !LocalWarning=>Level.Info,
        DownloadResult.Review or DownloadResult.NotChecked=>Level.Review,
        _=>Level.Warning
    };
    [JsonIgnore] public string Title=>Result switch
    {
        DownloadResult.Checked=>"Download checked",
        _ when SignatureOnly=>"Download signature unverified",
        DownloadResult.Review=>"Review download",
        DownloadResult.NotChecked when LocalWarning=>"Review download",
        DownloadResult.NotChecked=>"Download check incomplete",
        DownloadResult.Flagged=>"Download flagged",
        DownloadResult.Held=>"Download quarantined",
        DownloadResult.WindowsBlock=>"Windows blocked a download",
        _=>"Quarantine unconfirmed"
    };
    [JsonIgnore] public string Action=>Result switch
    {
        DownloadResult.Held=>"Encrypted copy verified and original removed. Running apps are unaffected.",
        DownloadResult.WindowsBlock=>"PhantomGuard did not move this file. Check Windows Security for details.",
        DownloadResult.HoldFailed=>"The file may still be accessible. Leave it closed and check Quarantine.",
        DownloadResult.Checked=>"No action taken. Unknown threats can still be missed.",
        DownloadResult.NotChecked=>"Leave it closed. Run a manual scan before opening.",
        _=>"No file moved by PhantomGuard. Leave it closed and review the file."
    };
    [JsonIgnore] public string Summary=>Name+" • "+Reason+" "+Action;
    [JsonIgnore] public string QuarantineOutcome=>Result switch
    {
        DownloadResult.Held=>"Confirmed at review time",
        DownloadResult.HoldFailed=>"Attempted, unconfirmed",
        _=>"No PhantomGuard quarantine by this check"
    };

    public string AsText()=>new StringBuilder("PhantomGuard  |  Download report").AppendLine()
        .AppendLine(Title).AppendLine("File  "+Display(Path.GetFileName(Name)))
        .AppendLine("Size  "+ScanReport.FormatSize(Bytes))
        .AppendLine(CatchUp?"Recent download review":"Live download review")
        .AppendLine($"Elapsed  {ElapsedMs} ms")
        .AppendLine("Defender custom scan  Not requested")
        .AppendLine("Windows AMSI  "+Provider)
        .AppendLine("Review evidence  "+Reason)
        .AppendLine("Embedded signature  "+(Signature??"No result recorded"))
        .AppendLine("PhantomGuard quarantine  "+QuarantineOutcome)
        .AppendLine(RunningApp)
        .AppendLine(Action)
        .AppendLine("This report cannot establish safety or confirm launch prevention. Keep untrusted files closed.")
        .ToString();

    public static string Display(string name,int max=255)
    {
        string clean=new string(name.Where(c=>!char.IsControl(c)&&char.GetUnicodeCategory(c)!=UnicodeCategory.Format).ToArray()).Trim();
        if(clean.Length==0)return "Unnamed file";
        return clean.Length>max?clean[..(max-17)]+"…"+clean[^16..]:clean;
    }
}

internal readonly record struct DownloadStamp(string Fingerprint,long Size)
{
    // A repeat-work hint only. Live notifications never consult the index and
    // neither proof of identity nor quarantine decisions rely on a filename.
    internal static DownloadStamp Read(FileInfo file)
    {
        string stamp=string.Join('\n',file.Name,file.CreationTimeUtc.Ticks.ToString(CultureInfo.InvariantCulture),
            file.LastWriteTimeUtc.Ticks.ToString(CultureInfo.InvariantCulture),file.Length.ToString(CultureInfo.InvariantCulture));
        return new(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(stamp))),file.Length);
    }
}
