// SPDX-License-Identifier: GPL-3.0-only
using PhantomGuard.Guard;
using LogItem=PhantomGuard.Guard.Entry;

namespace PhantomGuard.Desktop;

// Presentation only. Never infer a launch decision from an antivirus result.
internal sealed record ActivityNotice(string Label,string Next)
{
    internal const string Incident="Keep the file closed. A file action cannot stop a running app. If you opened it, run a full scan in Windows Security. From a trusted device, end unfamiliar sessions and change affected passwords.";
    internal static bool Confirmed(LogItem item)=>item.Report?.Outcome==ScanOutcome.Detection||
        item.Download?.Provider=="Malware detected";
    // Core journals a UTC attempt time and the exact LaunchFinding text.
    // Older or ambiguous formats remain unknown, even if they mention a denial.
    static ActivityNotice Launch(string detail)
    {
        var fields=detail.Split(" · ",2);
        if(fields.Length==2&&DateTime.TryParseExact(fields[0],"u",System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.None,out _))
        {
            if(fields[1]==MainWindow.LaunchFinding(LaunchDecision.WouldBlock))
                return new("Audit only · would block","Prevention is unconfirmed. Check whether the app ran.");
            if(fields[1]==MainWindow.LaunchFinding(LaunchDecision.Blocked))
                return new("Launch denied","Windows denied this attempt. Review the file separately.");
        }
        return new("Launch outcome unknown","No reliable launch decision. Keep the file closed.");
    }

    internal static ActivityNotice Scan(ScanReport report)
    {
        // Earlier journal records describe a changed selection only in the explanation.
        bool changed=report.FileStatus==FileState.Changed||
            report.FileStatus==FileState.Unknown&&report.Explanation is {} reason &&
            (reason.StartsWith("This selection changed.",StringComparison.Ordinal) ||
             reason.StartsWith("The file changed or ",StringComparison.Ordinal) ||
             reason.Contains("The original file changed or ",StringComparison.Ordinal));
        if(changed)
            return new(report.Outcome==ScanOutcome.Detection?"Detection · original changed or unavailable":"Inconclusive · file changed or unavailable",
                "Keep it closed. Select the current file again for a new scan.");
        return report.Outcome switch
        {
            ScanOutcome.Detection=>new("Detection confirmed","Keep it closed. Check Windows Security for the action taken."),
            ScanOutcome.QuarantineMatch=>new("Matches a previous hold","Keep it closed. This match does not confirm quarantine of this copy."),
            ScanOutcome.Review when report.RiskFound=>new("Suspected risk","Keep it closed. Review the warning and verify the source."),
            ScanOutcome.Review=>new("Source needs review","Keep it closed until you can verify the source."),
            ScanOutcome.NoDetectionReported when !report.Partial=>new("No detection reported","A scan can miss threats. Verify the source before opening."),
            _=>new("Inconclusive","Keep it closed. Review the missing checks and scan again.")
        };
    }

    internal static ActivityNotice Download(DownloadReport report)=>new(
        (report.Provider=="Malware detected"&&report.Result is DownloadResult.Held or DownloadResult.HoldFailed?
            "Detection confirmed · ":"")+(report.Result switch
    {
        DownloadResult.Held=>"Quarantine succeeded",
        DownloadResult.HoldFailed=>"Quarantine failed or unconfirmed",
        DownloadResult.WindowsBlock=>"Windows download block",
        DownloadResult.Checked=>"No detection reported",
        _ when report.SignatureOnly=>"Signature unverified",
        DownloadResult.NotChecked when report.LocalWarning=>"Suspected risk · check incomplete",
        DownloadResult.NotChecked=>"Inconclusive",
        DownloadResult.Flagged when report.Provider=="Malware detected"=>"Detection confirmed",
        DownloadResult.Flagged or DownloadResult.Review=>"Suspected risk",
        _=>"Inconclusive"
    }),report.Action);

    internal static ActivityNotice? For(LogItem item)=>item switch
    {
        {Kind:Kind.Scan,Report:{} scan}=>Scan(scan),
        {Kind:Kind.Download,Download:{} download}=>Download(download),
        {Kind:Kind.System,Title:"Windows launch evidence"}=>Launch(item.Detail),
        _=>null
    };

    internal static string Group(LogItem item)=>Confirmed(item)?"Urgent · review detections":item switch
    {
        {Download.Result:DownloadResult.HoldFailed}=>"Check failed quarantine",
        {Download.Result:DownloadResult.Held}=>"Review quarantined files",
        {Kind:Kind.System,Title:"Windows launch evidence"}=>"Review launch evidence",
        {Kind:Kind.Scan or Kind.Download}=>"Review files before opening",
        _=>"Review alerts"
    };
}
