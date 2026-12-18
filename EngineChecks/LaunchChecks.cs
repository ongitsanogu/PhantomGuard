// SPDX-License-Identifier: GPL-3.0-only
using PhantomGuard.Guard;

internal static class LaunchChecks
{
    // Run from Live when Debugging's synthetic inputs are present. The
    // packaged checks have no dependency on the separate lab directory.
    internal static int Lab()
    {
        var start=new DateTimeOffset(2026,12,15,12,0,0,TimeSpan.Zero);
        var policy=new Guid("11111111-2222-3333-4444-555555555555");
        const string digest="9DF0CAC4B330FD58A690E680888471340BB13D225BC03E31E598BE9D0A8FC45F";
        string Read(int id)=>File.ReadAllText(Path.Combine("SandboxLab","LaunchLab",$"Synthetic-{id}.xml"));
        LaunchDecision Check(params string[] input)=>LaunchEvidence.Classify(input,@"C:\Lab\Target.exe",digest,policy,start,start.AddSeconds(2));
        var audit=Read(3076);
        var denial=Read(3077);
        if(Check(audit)!=LaunchDecision.WouldBlock||Check(denial)!=LaunchDecision.Blocked||
           Check(audit,denial)!=LaunchDecision.Unknown)return 1;
        Console.WriteLine("OK: LaunchLab audit, enforced and conflicting synthetic inputs");
        return 0;
    }

    internal static int Run()
    {
        const string image=@"C:\Lab\Example.exe",device=@"\Device\HarddiskVolume7";
        string hash=new('B',64);
        Guid policy=new("12345678-2222-4444-8888-0123456789ab");
        var at=new DateTimeOffset(2026,1,1,12,0,0,TimeSpan.Zero);
        // Synthetic event shape only. No exported machine data or executable.
        string xml=$"""
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><Provider Name="Microsoft-Windows-CodeIntegrity" Guid="4ee76bd8-3cf4-44a0-a0ac-3937643e37a3" />
            <EventID>3077</EventID><TimeCreated SystemTime="{at.UtcDateTime:O}" />
            <EventRecordID>42</EventRecordID><Channel>Microsoft-Windows-CodeIntegrity/Operational</Channel></System>
            <EventData><Data Name="File Name">{device}\Lab\Example.exe</Data>
            <Data Name="Process Name">C:\Lab\Launcher.exe</Data>
            <Data Name="PolicyGUID">{policy:B}</Data>
            <Data Name="SI Signing Scenario">1</Data>
            <Data Name="SHA256 Hash">{new string('A',64)}</Data>
            <Data Name="SHA256 Flat Hash Size">32</Data>
            <Data Name="SHA256 Flat Hash">{hash}</Data></EventData></Event>
            """;
        string audit=xml.Replace("3077","3076");
        LaunchDecision Read(params string[] rows)=>LaunchEvidence.Classify(rows,image,hash,policy,at.AddSeconds(-1),at,device);
        void Check(bool success,string label)
        {
            if(!success)throw new Exception("FAILED: "+label);
            Console.WriteLine("OK: "+label);
        }
        Check(Read(xml)==LaunchDecision.Blocked,"Selected EXE and flat hash match native volume");
        Check(Read(audit.Replace(device,"C:"))==LaunchDecision.WouldBlock,"Audit only on DOS path");
        Check(Read()==LaunchDecision.Unknown,"Silence has no verdict");
        Check(Read(xml,audit)==LaunchDecision.Unknown&&Read(xml,xml)==LaunchDecision.Unknown,"Conflicting or repeated attempts");
        Check(Read(xml,xml.Replace(hash,new string('C',64)))==LaunchDecision.Unknown,"Ambiguous image replacement");
        foreach(var (find,replace) in new (string,string)[]{
            ("3077","3089"),("Operational","Other"),("Microsoft-Windows-CodeIntegrity\"","Other\""),
            ("4ee76bd8","5ee76bd8"),("12:00:00","12:00:01"),("12:00:00","11:59:58"),
            ("PolicyGUID","PolicyID"),("12345678","12345679"),("SHA256 Flat Hash","Other"),
            (">1<",">0<"),("SHA256 Flat Hash Size","MissingSize"),
            (">32<",">20<"),(hash,"00"),("Example.exe","Example.dll"),(device,device+"0"),
            (@"\Lab\",@"\Other\"),("EventRecordID>42","EventRecordID>0"),
            ("</EventData>","<Data Name=\"File Name\">duplicate</Data></EventData>")})
            Check(Read(xml.Replace(find,replace))==LaunchDecision.Unknown,"Reject altered "+find[..Math.Min(16,find.Length)]);
        Check(Read(xml.Replace("Example.exe","Library.dll").Replace("Launcher.exe","Example.exe"))==LaunchDecision.Unknown,
            "Never infer EXE denial from its DLL");
        Check(Read(xml,"<broken")==LaunchDecision.Unknown&&Read(xml,new string('x',65537))==LaunchDecision.Unknown,
            "Incomplete or oversized history invalidates a match");
        Check(Read(Enumerable.Repeat(xml.Replace("Example.exe","Other.exe"),64).Prepend(xml).ToArray())==LaunchDecision.Unknown,
            "History cap rejects partial evidence");
        Check(LaunchEvidence.Classify([xml],image,hash,policy,at.AddMinutes(-1),at,device)==LaunchDecision.Unknown,
            "Reject broad attempt windows");
        Check(SignInConnection.Target(@"""C:\My Lab\Example.exe""")==@"C:\My Lab\Example.exe"&&
            new[]{@"C:\My Lab\Example.exe",image+" /arg",@"C:\Lab\..\Example.exe",@"\\server\Example.exe",
                @"%TEMP%\Example.exe",image+":other.exe","Example.exe"}.All(x=>SignInConnection.Target(x)==null),
            "Only unambiguous direct local EXE commands");
        var app=new ReaderId(123,456,image);
        Check(SignInConnection.Matches(image,()=>app,pid=>pid==123),"Same process owns an established non-loopback connection");
        foreach(var next in new ReaderId?[]{null,app with {Started=457},app with {Pid=124},app with {Image=@"C:\Other\Example.exe"}})
        {
            int calls=0;
            Check(!SignInConnection.Matches(image,()=>calls++==0?app:next,_=>true),"Reject changed or exited connection owner");
        }
        Check(!SignInConnection.Matches(image,()=>app,_=>false)&&!SignInConnection.Matches(image,()=>app,_=>throw new IOException()),
            "Missing TCP evidence cannot support correlation");
        return 0;
    }
}
