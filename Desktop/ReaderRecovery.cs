// SPDX-License-Identifier: GPL-3.0-only
using System.Runtime.CompilerServices;
using PhantomGuard.Guard;

namespace PhantomGuard.Desktop;

// One private, content-free session token. Never replay a PID, path or release
// request from disk. A missing clean stop cannot establish native cleanup.
internal sealed class ReaderRecovery
{
    static readonly ConditionalWeakTable<GuardSession,ReaderRecovery> sessions=new();
    internal static ReaderRecovery For(GuardSession session)=>sessions.GetValue(session,s=>new(s.Root));
    readonly string path;
    FileStream? owner;
    Guid previous;
    internal bool Pending {get;private set;}
    internal const string Warning="Reader response is off. The last session did not confirm a clean stop. Process state, filter cleanup and traffic are unknown.";

    internal ReaderRecovery(string root)
    {
        path=Path.Combine(root,"reader-session.v1");
        try{previous=ReadToken();Pending=true;}
        catch(FileNotFoundException){}
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException){Pending=true;}
    }

    Guid ReadToken()
    {
        GuardPaths.ValidateFile(path);
        using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.None);
        Span<byte> data=stackalloc byte[16];
        if(file.Length!=data.Length)throw new IOException("Unexpected reader session record.");
        file.ReadExactly(data);
        return new Guid(data);
    }

    internal void Start(Action arm)
    {
        if(Pending||owner!=null)throw new InvalidOperationException("Review the existing reader session first.");
        GuardPaths.ValidateFolder(Path.GetDirectoryName(path)!);
        owner=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None);
        previous=Guid.NewGuid();
        try
        {
            owner.Write(previous.ToByteArray());
            owner.Flush(true);
            arm();
        }
        catch{Finish();throw;}
    }

    internal void Stop(GuardSession session)
    {
        session.StopResponse(); // Refusal must leave the token locked and intact.
        if(owner!=null)Finish();
    }

    void Finish()
    {
        Pending=true;
        owner!.Dispose();
        owner=null;
        Acknowledge();
    }

    internal void Acknowledge()
    {
        if(!Pending||owner!=null)throw new InvalidOperationException("Reader session changed.");
        try
        {
            var token=ReadToken();
            if(token==Guid.Empty||token!=previous)throw new IOException("Reader session changed or could not be verified. Restart to review.");
            File.Delete(path);
        }
        catch(FileNotFoundException){}
        Pending=false;
    }
}
