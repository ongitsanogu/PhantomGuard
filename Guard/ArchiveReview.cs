// SPDX-License-Identifier: GPL-3.0-only
using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;

namespace PhantomGuard.Guard;

// Look inside one ZIP layer. No archive member name is used as a path or
// written to history. An inner match to a manual hold is advisory because
// the whole ZIP is not necessarily the file the user chose to isolate.
internal static class ArchiveReview
{
    const int MaxMembers=256,MaxChecks=24,MaxEntry=16*1024*1024,MaxTotal=32*1024*1024;
    internal static bool FitsMember(int count,int previous,long size)=>
        count is >=0 and <MaxChecks&&previous is >=0 and <=MaxTotal&&size is >0 and <=MaxEntry&&size<=MaxTotal-previous;
    internal static bool Supported(string path)=>Path.GetExtension(path).Equals(".zip",StringComparison.OrdinalIgnoreCase);
    internal static bool IsZip(ReadOnlySpan<byte> data)=>data.StartsWith("PK\x03\x04"u8)||data.StartsWith("PK\x05\x06"u8);
    static readonly uint[] crcTable=BuildTable();
    static uint[] BuildTable()
    {
        var table=new uint[256];
        for(uint i=0;i<table.Length;i++)
        {
            uint crc=i;
            for(int bit=0;bit<8;bit++)crc=(crc&1)==1?0xedb88320u^(crc>>1):crc>>1;
            table[i]=crc;
        }
        return table;
    }

    static uint Checksum(ReadOnlySpan<byte> data)
    {
        uint crc=0xffffffff;
        foreach(byte b in data)crc=crcTable[(crc^b)&255]^(crc>>8);
        return ~crc;
    }

    // Check bounds before the ZIP reader allocates per-entry objects. Decline
    // multi-part and ZIP64 archives, malformed offsets and very large directories.
    static bool WithinBudget(ReadOnlySpan<byte> data)
    {
        int position=data.LastIndexOf("PK\x05\x06"u8);
        if(position<0||data.Length-position<22)return false;
        var end=data[position..];
        int entries=BinaryPrimitives.ReadUInt16LittleEndian(end[10..]);
        long size=BinaryPrimitives.ReadUInt32LittleEndian(end[12..]);
        long offset=BinaryPrimitives.ReadUInt32LittleEndian(end[16..]);
        return BinaryPrimitives.ReadUInt32LittleEndian(end[4..])==0&&
            BinaryPrimitives.ReadUInt16LittleEndian(end[8..])==entries&&entries<=MaxMembers&&
            size<=262144&&offset+size==position&&end.Length==22+BinaryPrimitives.ReadUInt16LittleEndian(end[20..]);
    }

    internal static FileReview Inspect(FileReview outer,byte[] data,Vault.ManualIndex? index,Func<byte[],string,BufferVerdict> provider)
    {
        const string unsupported="The ZIP is unreadable or exceeds local inspection limits. Contents unverified.";
        if(!WithinBudget(data))return outer with {Partial=true,ArchiveNote=unsupported};
        int checkedCount=0,total=0;
        bool incomplete=false,executable=false;
        string? concern=outer.Concern;
        var verdict=outer.Antivirus;
        try
        {
            using var input=new MemoryStream(data,false);
            using var archive=new ZipArchive(input,ZipArchiveMode.Read);
            if(archive.Entries.Count>MaxMembers)throw new InvalidDataException();
            foreach(var member in archive.Entries)
            {
                if(member.Name.Length==0)continue;
                if(member.IsEncrypted||Supported(member.Name)){incomplete=true;continue;}
                if(!DownloadWatch.Eligible(member.Name))continue;
                executable=true;
                if(!FitsMember(checkedCount,total,member.Length))
                {
                    incomplete=true;
                    continue;
                }
                var bytes=new byte[(int)member.Length];
                total+=bytes.Length;
                checkedCount++;
                try
                {
                    using var stream=member.Open();
                    stream.ReadExactly(bytes);
                    if(stream.ReadByte()!=-1||Checksum(bytes)!=member.Crc32){incomplete=true;continue;}
                    var name=Path.GetFileName(member.Name);
                    var item=provider(bytes,name);
                    if(item==BufferVerdict.Malware)
                        return outer with {Antivirus=item,Runnable=true,ArchiveNote="Windows antivirus detected malware inside the ZIP. Leave it closed."};
                    if(item==BufferVerdict.Policy)verdict=item;
                    if(item==BufferVerdict.Unavailable)incomplete=true;
                    if(index!=null)
                    {
                        var match=index.Contains(Convert.ToHexString(SHA256.HashData(bytes)));
                        if(match==true)concern="An item inside the ZIP matches a manual hold. Keep this archive closed.";
                        if(match==null)incomplete=true;
                    }
                    concern??=FileReview.Analyze(name,bytes,out _);
                }
                catch(Exception){incomplete=true;}
                finally {CryptographicOperations.ZeroMemory(bytes);ScanMemory.Released(bytes.Length);}
            }
        }
        catch(Exception){incomplete=true;}
        string summary=$"ZIP review covered {checkedCount} app or script "+(checkedCount==1?"entry.":"entries.");
        if(incomplete)summary+=" Some contents could not be verified.";
        else if(executable)summary+=" This archive contains runnable content.";
        return outer with {Antivirus=verdict,Concern=concern,Runnable=executable||outer.Runnable,Partial=incomplete,ArchiveNote=summary};
    }
}
