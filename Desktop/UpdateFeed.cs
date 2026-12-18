// SPDX-License-Identifier: GPL-3.0-only
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using PhantomGuard.Guard;

namespace PhantomGuard.Desktop;

internal readonly record struct ReleaseVersion(Version Core,int? Preview):IComparable<ReleaseVersion>
{
    public int CompareTo(ReleaseVersion other)
    {
        int order=Core.CompareTo(other.Core);
        if(order!=0)return order;
        if(Preview==null)return other.Preview==null?0:1;
        return other.Preview==null?-1:Preview.Value.CompareTo(other.Preview.Value);
    }
    internal static ReleaseVersion? Parse(string? tag)
    {
        if(tag==null||tag.Length>40||!Regex.IsMatch(tag,@"\Av[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}(-preview\.[1-9][0-9]{0,4})?\z"))return null;
        string[] parts=tag[1..].Split("-preview.");
        var core=Version.Parse(parts[0]);
        if(core.ToString(3)!=parts[0]||core.Major>255||core.Minor>255||core.Build>65535)return null;
        return new(core,parts.Length==1?null:int.Parse(parts[1],CultureInfo.InvariantCulture));
    }
}

internal sealed record ReleaseAsset(string Tag,string Name,long Size,string Hash,string Signature)
{
    internal bool Authentic(RSA key)
    {
        if(ReleaseVersion.Parse(Tag)==null||Name is not (UpdateFeed.Msi or UpdateFeed.Portable)||
            Size is <=0 or >167772160||Hash is not {Length:64}||!Hash.All(char.IsAsciiHexDigit)||
            Signature is not {Length:512})return false;
        var bytes=Encoding.ASCII.GetBytes(FormattableString.Invariant($"PhantomGuard/v1\n{Tag}\n{Name}\n{Size}\n{Hash}"));
        try{return key.VerifyData(bytes,Convert.FromBase64String(Signature),HashAlgorithmName.SHA256,RSASignaturePadding.Pss);}
        catch(FormatException){return false;}
        catch(CryptographicException){return false;}
    }
    internal void Verify(Stream file)
    {
        if(file.Length!=Size||!Convert.ToHexStringLower(SHA256.HashData(file)).Equals(Hash,StringComparison.Ordinal))
            throw new InvalidDataException("The downloaded file does not match the signed release.");
        file.Position=0;
    }
}

internal static class UpdateFeed
{
    internal const string Msi="PhantomGuard-Setup-x64.msi",Portable="PhantomGuard-Portable-x64.zip";
    internal const string Releases="https://github.com/ongitsanogu/PhantomGuard/releases";
    const string Feed="https://api.github.com/repos/ongitsanogu/PhantomGuard/releases?per_page=20";
    internal static readonly string Current="v"+typeof(UpdateFeed).Assembly
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion.Split('+')[0];
    internal static RSA PublicKey()
    {
        using var stream=typeof(UpdateFeed).Assembly.GetManifestResourceStream("PhantomGuard.UpdateKey")!;
        using var reader=new StreamReader(stream);
        var key=RSA.Create();
        key.ImportSubjectPublicKeyInfo(Convert.FromBase64String(reader.ReadToEnd()),out _);
        return key;
    }

    internal static ReleaseAsset? Select(Stream json,string current,string name,RSA key,bool includeCurrent=false)
    {
        var installed=ReleaseVersion.Parse(current)??throw new InvalidDataException("Unknown installed version.");
        using var doc=JsonDocument.Parse(json,new JsonDocumentOptions{MaxDepth=24});
        ReleaseVersion? latest=null;
        JsonElement selected=default;
        foreach(var item in doc.RootElement.EnumerateArray())
        {
            if(item.GetProperty("draft").GetBoolean())continue;
            var v=ReleaseVersion.Parse(item.GetProperty("tag_name").GetString());
            if(v==null||(installed.Preview==null&&v.Value.Preview!=null))continue;
            if(item.GetProperty("prerelease").GetBoolean()!=(v.Value.Preview!=null))continue;
            if(latest==null||v.Value.CompareTo(latest.Value)>0){latest=v;selected=item;}
        }
        if(latest==null)throw new InvalidDataException("No matching releases found.");
        int order=latest.Value.CompareTo(installed);
        if(order<0||order==0&&!includeCurrent)return null;
        var tag=selected.GetProperty("tag_name").GetString()!;
        var asset=selected.GetProperty("assets").EnumerateArray().Single(a=>a.GetProperty("name").GetString()==name);
        string? digest=asset.GetProperty("digest").GetString();
        if(asset.GetProperty("state").GetString()!="uploaded"||digest is not {Length:71}||
            !digest.StartsWith("sha256:",StringComparison.Ordinal))throw new InvalidDataException("Release checksum unavailable.");
        string body=selected.GetProperty("body").GetString()??"";
        var matches=Regex.Matches(body,"<!-- PhantomGuard-v1 "+Regex.Escape(name)+" ([A-Za-z0-9+/]{512}) -->");
        if(matches.Count!=1)throw new InvalidDataException("Release signature unavailable.");
        var result=new ReleaseAsset(tag,name,asset.GetProperty("size").GetInt64(),digest[7..],matches[0].Groups[1].Value);
        if(!result.Authentic(key))throw new InvalidDataException("The release signature is invalid.");
        return result;
    }

    internal static bool Allowed(Uri uri)=>uri.IsAbsoluteUri&&uri.Scheme=="https"&&uri.IsDefaultPort&&uri.UserInfo.Length==0&&
        uri.IdnHost is "api.github.com" or "github.com" or "release-assets.githubusercontent.com" or "objects.githubusercontent.com";
    static async Task Fetch(Uri request,Stream output,long limit,CancellationToken ct)
    {
        using var client=new HttpClient(new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false,UseDefaultCredentials=false});
        client.DefaultRequestHeaders.UserAgent.ParseAdd("PhantomGuard-Update");
        for(int hop=0;hop<5&&Allowed(request);hop++)
        {
            using var response=await client.GetAsync(request,HttpCompletionOption.ResponseHeadersRead,ct).ConfigureAwait(false);
            if((int)response.StatusCode is 301 or 302 or 303 or 307 or 308&&response.Headers.Location is {} location)
            {
                request=new Uri(request,location);
                continue;
            }
            if(response.StatusCode!=HttpStatusCode.OK||response.Content.Headers.ContentLength>limit)
                throw new IOException("GitHub did not return the expected release.");
            using var input=await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            var buffer=new byte[65536];
            int n;
            while((n=await input.ReadAsync(buffer,ct).ConfigureAwait(false))>0)
            {
                if(output.Position+n>limit)throw new InvalidDataException("Release exceeded the expected size.");
                await output.WriteAsync(buffer.AsMemory(0,n),ct).ConfigureAwait(false);
            }
            output.Position=0;
            return;
        }
        throw new InvalidDataException("Unexpected GitHub redirect.");
    }

    internal static async Task<ReleaseAsset?> Check(string name,CancellationToken cancel,bool includeCurrent=false)
    {
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(cancel);
        timeout.CancelAfter(TimeSpan.FromSeconds(18));
        using var data=new MemoryStream();
        await Fetch(new Uri(Feed),data,2*1024*1024,timeout.Token).ConfigureAwait(false);
        using var key=PublicKey();
        return Select(data,Current,name,key,includeCurrent);
    }

    internal static async Task Download(ReleaseAsset wanted,string folder,CancellationToken cancel)
    {
        if(await Check(wanted.Name,cancel).ConfigureAwait(false)!=wanted)
            throw new InvalidDataException("The release changed. Check for updates again.");
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(cancel);
        timeout.CancelAfter(TimeSpan.FromMinutes(5));
        string path=Path.Combine(folder,wanted.Name);
        var output=new FileStream(path,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None,65536,true);
        try
        {
            using(output)
            {
                await Fetch(new Uri($"{Releases}/download/{wanted.Tag}/{wanted.Name}"),output,wanted.Size,timeout.Token).ConfigureAwait(false);
                wanted.Verify(output);
            }
        }
        catch
        {
            try{File.Delete(path);}catch(IOException){}
            throw;
        }
    }
}
