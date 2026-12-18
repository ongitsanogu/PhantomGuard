// SPDX-License-Identifier: GPL-3.0-only
using System.Security.Cryptography;

namespace PhantomGuard.Guard;

internal enum BufferVerdict { NoDetection, Malware, Policy, Unavailable }

// Only an explicit malware result or a byte-for-byte match to a manual hold
// qualifies for automatic action. Static observations are always advisory.
internal sealed record FileReview(Candidate File,BufferVerdict Antivirus,bool? Match,string? Concern,bool Runnable)
{
    internal string? ArchiveNote {get;init;}
    internal string? Signature {get;init;}
    internal bool Partial {get;init;}
    internal bool ComparedHolds {get;init;}=true;
    internal string Evidence =>
        (Partial?"Partial local review. ":"Checked local indicators. ")+Local+
        (Match==false?(ComparedHolds?" No whole-file manual hold match.":" Manual hold comparison skipped."):"")+
        (Match==true&&Concern!=null?" "+Concern:"")+
        (ArchiveNote!=null?" "+ArchiveNote:"");
    internal bool Hold=>Antivirus==BufferVerdict.Malware||Match==true;
    internal string Provider=>Antivirus switch
    {
        BufferVerdict.Malware=>"Malware detected",
        BufferVerdict.Policy=>"Blocked by policy",
        BufferVerdict.NoDetection=>"No detection",
        _=>"Unavailable"
    };
    internal string Local=>Match switch
    {
        true=>"Exact match to a file you manually quarantined. Keep it closed.",
        null=>"Some quarantine records were unreadable. "+Concern,
        _=>Concern??(Antivirus==BufferVerdict.Malware?"Keep this file closed. Review the antivirus result.":
            Partial?"Some contents could not be checked. Leave this file closed.":
            Runnable?"This file can run code. Keep it closed unless you can verify its source.":
            "No local warning signs found. Unknown threats can still be missed.")
    };

    internal static FileReview Read(string path,Vault? vault,Func<byte[],string,BufferVerdict>? provider=null,bool archives=true)
        =>ReadCore(path,vault,provider,archives,false);

    // Only the grouped-reader decision can use this short circuit. A fresh
    // manual match is sufficient to pause. Never present it as a completed scan.
    internal static FileReview ForReader(string path,Vault vault,Func<byte[],string,BufferVerdict>? provider=null)
        =>ReadCore(path,vault,provider,false,true);

    static FileReview ReadCore(string path,Vault? vault,Func<byte[],string,BufferVerdict>? provider,bool archives,bool reader)
    {
        GuardPaths.ValidateFile(path);
        using var stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        string id=LocalFile.Id(stream.SafeFileHandle);
        if(stream.Length is <=0 or >Vault.Limit)throw new IOException("Choose a nonempty file up to 32 MiB.");
        var data=new byte[(int)stream.Length];
        try
        {
            stream.ReadExactly(data);
            string digest=Convert.ToHexString(SHA256.HashData(data));
            var file=new Candidate(path,id,data.Length,System.IO.File.GetLastWriteTimeUtc(path).Ticks,digest);
            string name=Path.GetFileName(path);
            var index=vault?.ManualHolds();
            bool? match=index==null?false:index.Contains(digest);
            if(reader&&match==true&&CanRun(name,data))
                return new FileReview(file,BufferVerdict.Unavailable,true,null,true){Partial=true};
            var concern=Analyze(name,data,out bool runnable);
            BufferVerdict result;
            try {result=(provider??DownloadWatch.CheckBuffer)(data,name);}
            catch(Exception){result=BufferVerdict.Unavailable;}
            SignatureEvidence? signature=!reader&&WindowsFileEvidence.IsProgram(data)?
                WindowsFileEvidence.Signature(path,stream.SafeFileHandle):null;
            concern??=signature?.Caution;
            var review=new FileReview(file,result,match,concern,runnable){Signature=signature?.Label,ComparedHolds=index!=null};
            if(ArchiveReview.Supported(path)||ArchiveReview.IsZip(data))
            {
                if(!archives||review.Hold)return review with {Partial=true,ArchiveNote="ZIP contents skipped."};
                var inspected=ArchiveReview.Inspect(review,data,index,provider??DownloadWatch.CheckBuffer);
                // A member detection ends inspection early. The rest is unknown.
                return inspected.Antivirus==BufferVerdict.Malware?inspected with {Partial=true}:inspected;
            }
            return review;
        }
        finally {CryptographicOperations.ZeroMemory(data);ScanMemory.Released(data.Length);}
    }

    internal bool StillMatches()=>Recheck()==FileState.Checked;
    internal FileState Recheck()
    {
        try
        {
            GuardPaths.ValidateFile(File.File);
            using var input=new FileStream(File.File,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(input.Length!=File.Size||LocalFile.Id(input.SafeFileHandle)!=File.Identity||
                System.IO.File.GetLastWriteTimeUtc(File.File).Ticks!=File.LastWrite)return FileState.Changed;
            if(File.Digest is not {Length:64})return FileState.Unavailable;
            return Convert.ToHexString(SHA256.HashData(input))==File.Digest?FileState.Checked:FileState.Changed;
        }
        catch(Exception){return FileState.Unavailable;}
    }

    // Bounded byte searches only. Never load, unpack or invoke the selected file.
    static bool CanRun(string name,ReadOnlySpan<byte> data)=>data.StartsWith("MZ"u8)||DownloadWatch.Eligible(name);
    internal static string? Analyze(string name,ReadOnlySpan<byte> data,out bool runnable)
    {
        bool image=data.StartsWith("MZ"u8);
        runnable=CanRun(name,data);
        if(!runnable)return null;
        string suffix=Path.GetExtension(name).ToLowerInvariant();
        string inner=Path.GetExtension(Path.GetFileNameWithoutExtension(name)).ToLowerInvariant();
        if(name.Any(c=>c is >= '\u202A' and <= '\u202E' or >= '\u2066' and <= '\u2069')||
            inner is ".pdf" or ".jpg" or ".png" or ".doc" or ".docx" or ".txt" or ".xlsx" or ".mp4"||
            image&&suffix is ".jpg" or ".pdf" or ".png" or ".txt" or ".docx")
            return "The filename can hide an executable. Treat this file as untrusted and keep it closed.";
        bool capture=data.IndexOf("CopyFromScreen"u8)>=0||data.IndexOf("BitBlt"u8)>=0;
        bool input=data.IndexOf("GetAsyncKeyState"u8)>=0||data.IndexOf("SetWindowsHookEx"u8)>=0;
        bool network=data.IndexOf("System.Net.Sockets"u8)>=0||data.IndexOf("TcpClient"u8)>=0||
            data.IndexOf("WSAStartup"u8)>=0||data.IndexOf("WinHttpSendRequest"u8)>=0;
        if(network&&(input||capture))
            return "Possible remote access. The file references networking and "+
                (input&&capture?"keyboard monitoring and screen capture":input?"keyboard monitoring":"screen capture")+
                ". Legitimate tools can do this too. Keep this file closed unless you can verify its source.";
        return null;
    }
}
