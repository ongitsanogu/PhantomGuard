// SPDX-License-Identifier: GPL-3.0-only
using System.Runtime.InteropServices;
using System.Text.Json;

namespace PhantomGuard.Guard;

public sealed record TimelineItem(long Number,Entry Event,bool NeedsReview)
{
    public bool RoutineDownload {get;init;}
}
public sealed record ActivitySummary(int Pending,int Urgent,int Downloads,int Held);

// Windows inbox SQLite. File activity uses a separate metadata-only receipt
// index. All event content is bound as a value, never interpolated into a query.
public sealed class Journal : IDisposable
{
    const string Lib="winsqlite3.dll";
    [DllImport(Lib,CallingConvention=CallingConvention.Cdecl,CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern int sqlite3_open16(string filename,out nint db);
    [DllImport(Lib,CallingConvention=CallingConvention.Cdecl)]
    static extern int sqlite3_close(nint db);
    [DllImport(Lib,CallingConvention=CallingConvention.Cdecl,CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern int sqlite3_prepare16_v2(nint db,string sql,int bytes,out nint stmt,nint tail);
    [DllImport(Lib,CallingConvention=CallingConvention.Cdecl)]
    static extern int sqlite3_step(nint stmt);
    [DllImport(Lib,CallingConvention=CallingConvention.Cdecl)]
    static extern int sqlite3_finalize(nint stmt);
    [DllImport(Lib,CallingConvention=CallingConvention.Cdecl)]
    static extern int sqlite3_bind_int64(nint stmt,int index,long number);
    [DllImport(Lib,CallingConvention=CallingConvention.Cdecl,CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern int sqlite3_bind_text16(nint stmt,int index,string text,int bytes,nint destructor);
    [DllImport(Lib,CallingConvention=CallingConvention.Cdecl)]
    static extern nint sqlite3_column_text16(nint stmt,int index);
    [DllImport(Lib,CallingConvention=CallingConvention.Cdecl)]
    static extern long sqlite3_column_int64(nint stmt,int index);
    [DllImport(Lib,CallingConvention=CallingConvention.Cdecl)]
    static extern int sqlite3_busy_timeout(nint db,int milliseconds);

    readonly object gate=new();
    nint db;
    int writes;
    public bool Temporary {get;private set;}
    public Journal(string folder)
    {
        GuardPaths.ValidateFolder(folder);
        var path=Path.Combine(folder,"events.sqlite");
        try
        {
            if(Path.Exists(path))GuardPaths.ValidateFile(path);
            Open(path);
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException)
        {
            // A damaged or busy log must not prevent the rest of the companion
            // from starting. Never delete or rename the original automatically.
            Temporary=true;
            Open(":memory:");
        }
    }

    void Open(string path)
    {
        try
        {
            Check(sqlite3_open16(path,out db));
            if(db==0)throw new IOException("Unable to open activity.");
            Check(sqlite3_busy_timeout(db,500));
            Execute("PRAGMA trusted_schema=OFF");
            Execute("PRAGMA secure_delete=ON");
            Execute("CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY,stamp INTEGER NOT NULL,body TEXT NOT NULL)");
            // Older releases write three columns explicitly. Defaults preserve
            // those records without claiming old alerts still require action.
            var columns=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Execute("PRAGMA table_info(events)",read:stmt=>columns.Add(Text(stmt,1)));
            if(!columns.Contains("pending"))Execute("ALTER TABLE events ADD COLUMN pending INTEGER NOT NULL DEFAULT 0");
            if(!columns.Contains("download"))Execute("ALTER TABLE events ADD COLUMN download INTEGER NOT NULL DEFAULT 0");
            Execute("CREATE TABLE IF NOT EXISTS receipts(fingerprint TEXT PRIMARY KEY,stamp INTEGER NOT NULL,expires INTEGER NOT NULL DEFAULT 0)");
            columns.Clear();
            Execute("PRAGMA table_info(receipts)",read:stmt=>columns.Add(Text(stmt,1)));
            if(!columns.Contains("expires"))Execute("ALTER TABLE receipts ADD COLUMN expires INTEGER NOT NULL DEFAULT 0");
            Execute("SELECT seq,body,pending,download,stamp FROM events LIMIT 0");
            Execute("SELECT fingerprint,stamp,expires FROM receipts LIMIT 0");
            UpgradeDownloadVisibility();
        }
        catch { Dispose(); throw; }
    }
    static void Check(int code)
    {
        if(code!=0) throw new IOException("Event store unavailable ("+code+").");
    }

    static string Text(nint stmt,int column)=>Marshal.PtrToStringUni(sqlite3_column_text16(stmt,column))??"";
    static int Number(nint stmt,int column)=>(int)sqlite3_column_int64(stmt,column);

    void Execute(string sql,long? number=null,string? body=null,Action<nint>? read=null,long? priority=null,long? download=null)
    {
        lock(gate)
        {
            ObjectDisposedException.ThrowIf(db==0,this);
            Check(sqlite3_prepare16_v2(db,sql,-1,out var stmt,0));
            try
            {
                if(number.HasValue) Check(sqlite3_bind_int64(stmt,1,number.Value));
                if(body!=null) Check(sqlite3_bind_text16(stmt,2,body,-1,-1));
                if(priority.HasValue)Check(sqlite3_bind_int64(stmt,3,priority.Value));
                if(download.HasValue)Check(sqlite3_bind_int64(stmt,4,download.Value));
                int status;
                while((status=sqlite3_step(stmt))==100)
                    read?.Invoke(stmt);
                if(status!=101) Check(status);
            }
            finally { sqlite3_finalize(stmt); }
        }
    }

    // Download column values are 0 for other events, 1 for download findings,
    // 2 for quarantine and 3 for routine receipts. Preserve old report bodies.
    void UpgradeDownloadVisibility()
    {
        int version=0;
        Execute("PRAGMA user_version",read:s=>version=Number(s,0));
        if(version!=0)return;
        Execute("BEGIN IMMEDIATE");
        try
        {
            foreach(var row in Read(4000))
                if(row.Event is {Kind:Kind.Download,Level:Level.Info,Download:{Priority:Level.Info}} or
                    {Kind:Kind.Download,Level:Level.Info,Download:null,Title:"Download checked" or "Download check incomplete"})
                    Execute("UPDATE events SET download=3,pending=0 WHERE seq=? AND download=1 AND pending<2",row.Number);
            Execute("PRAGMA user_version=1");
            Execute("COMMIT");
        }
        catch {Execute("ROLLBACK");throw;}
    }
    public void Add(Entry entry)=>Add(entry,entry.NeedsReview,entry.Download?.Result);
    internal void Add(Entry entry,bool needsReview,DownloadResult? outcome)
    {
        Execute("INSERT INTO events(stamp,body,pending,download) VALUES(?,?,?,?)",entry.When.ToUnixTimeSeconds(),
            JsonSerializer.Serialize(entry),priority:needsReview?(int)entry.Level:0,
            download:outcome==null?0:outcome==DownloadResult.Held?2:entry.Level==Level.Info?3:1);
        if((Interlocked.Increment(ref writes)&63)==0) Trim();
    }
    void Trim() => Execute("DELETE FROM events WHERE seq <= (SELECT seq FROM events ORDER BY seq DESC LIMIT 1 OFFSET 4000)");
    public void Prune(int days)
    {
        if (days<=0) throw new ArgumentOutOfRangeException(nameof(days));
        Execute("DELETE FROM events WHERE stamp < ?",DateTimeOffset.UtcNow.AddDays(-days).ToUnixTimeSeconds());
        Execute("DELETE FROM receipts WHERE stamp < ?1-604800 OR (expires>0 AND expires<=?1)",DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        Execute("DELETE FROM receipts WHERE rowid IN (SELECT rowid FROM receipts ORDER BY stamp DESC,rowid DESC LIMIT -1 OFFSET 8192)");
        Trim();
    }
    public List<Entry> Get(int count=100)=>Read(count).Select(row=>row.Event).ToList();
    public List<TimelineItem> Read(int count=100,bool pendingOnly=false,bool includeRoutine=true)
    {
        var list=new List<TimelineItem>();
        Execute("SELECT seq,body,pending,download FROM events "+(pendingOnly?"WHERE pending>0 ORDER BY pending DESC,":
            includeRoutine?"ORDER BY ":"WHERE download<>3 ORDER BY ")+
            "seq DESC LIMIT ?",Math.Clamp(count,1,4000),read:stmt=>
        {
            string text=Text(stmt,1);
            try
            {
                if(text.Length>=32768||JsonSerializer.Deserialize<Entry>(text) is not {Title:not null,Detail:not null} e||
                    !Enum.IsDefined(e.Level)||!Enum.IsDefined(e.Kind))return;
                if(e.Report is {} report&&(report.Findings==null||report.FileName==null||report.Explanation==null||
                    !Enum.IsDefined(report.Outcome)||report.Findings.Length>5||
                    report.Findings.Any(f=>f is not {Name:not null,Severity:not null,Action:not null})))
                    e=e with {Report=null};
                if(e.Download is {} d&&(d.Name==null||d.Provider==null||d.Reason==null||!Enum.IsDefined(d.Result)))
                    e=e with {Download=null};
                if(e is {Kind:Kind.Download,Level:not Level.Warning,Download:{Priority:Level.Info} quiet})
                    e=e with {Level=Level.Info,Title=quiet.Title};
                list.Add(new(sqlite3_column_int64(stmt,0),e,Number(stmt,2)>0){RoutineDownload=Number(stmt,3)==3});
            }
            catch(JsonException) { }
        });
        return list;
    }

    public ActivitySummary Summary()
    {
        ActivitySummary result=new(0,0,0,0);
        Execute("SELECT SUM(pending>0),SUM(pending=2),SUM(download>0 AND stamp>=?1),SUM(download=2 AND stamp>=?1) FROM events",
            DateTimeOffset.UtcNow.AddDays(-1).ToUnixTimeSeconds(),read:s=>result=new(Number(s,0),Number(s,1),Number(s,2),Number(s,3)));
        return result;
    }

    public void MarkReviewed(long number)=>Execute("UPDATE events SET pending=0 WHERE seq=?",number);
    public void ReviewThrough(long number)=>Execute("UPDATE events SET pending=0 WHERE seq<=? AND pending>0",number);

    internal HashSet<string> RecentlyChecked(DateTimeOffset? at=null)
    {
        var known=new HashSet<string>(StringComparer.Ordinal);
        Execute("SELECT fingerprint FROM receipts WHERE stamp>=?1-604800 AND (expires=0 OR expires>?1) ORDER BY stamp DESC,rowid DESC LIMIT 8192",
            (at??DateTimeOffset.UtcNow).ToUnixTimeSeconds(),read:s=>known.Add(Text(s,0)));
        return known;
    }
    internal void Remember(DownloadStamp stamp,TimeSpan? retry=null)
    {
        var now=DateTimeOffset.UtcNow;
        Execute("INSERT OR REPLACE INTO receipts(stamp,fingerprint,expires) VALUES(?,?,?)",
            now.ToUnixTimeSeconds(),stamp.Fingerprint,priority:retry is {} delay?now.Add(delay).ToUnixTimeSeconds():0);
    }
    internal void ForgetChecks()=>Execute("DELETE FROM receipts");
    public void Clear()
    {
        lock(gate){Execute("DELETE FROM events");ForgetChecks();}
    }
    public void Dispose()
    {
        lock(gate) {if(db!=0) sqlite3_close(db);db=0;}
    }
}
