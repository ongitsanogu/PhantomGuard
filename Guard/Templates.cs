// SPDX-License-Identifier: GPL-3.0-only
using System.Text;
using System.Text.Json;

namespace PhantomGuard.Guard;

public sealed record Template(Bait Type,string File,string Label,string Family);

public static class Templates
{
    public static IReadOnlyList<Template> All {get;}=Array.AsReadOnly<Template>([
        new(Bait.Wallet,"Wallet backup.txt","Wallet backup","Wallets"),
        new(Bait.Passwords,"Saved accounts.csv","Account list","Accounts"),
        new(Bait.Notes,"Private notes.txt","Personal notes","Records"),
        new(Bait.SeedPhrase,"seedphrase.txt","Seed phrase","Wallets"),
        new(Bait.Mnemonic,"mnemonic.txt","Mnemonic","Wallets"),
        new(Bait.RecoveryPhrase,"recovery phrase.txt","Recovery phrase","Wallets"),
        new(Bait.WalletRecovery,"Wallet Recovery.txt","Wallet recovery","Wallets"),
        new(Bait.ColdStorage,"Cold Storage.txt","Cold storage","Wallets"),
        new(Bait.BackupCodes,"backup-codes.txt","Backup codes","Recovery"),
        new(Bait.RecoveryCodes,"recovery_codes.txt","Recovery codes","Recovery"),
        new(Bait.TwoFactor,"2FA backup.txt","Two-factor backup","Recovery"),
        new(Bait.AccountRecovery,"Account Recovery.txt","Account recovery","Recovery"),
        new(Bait.EmailBackup,"Email recovery.txt","Email recovery","Recovery"),
        new(Bait.PasswordExport,"passwords.csv","Password export","Accounts"),
        new(Bait.Logins,"logins.csv","Login list","Accounts"),
        new(Bait.Bookmarks,"bookmarks.json","Saved links","Accounts"),
        new(Bait.AccountExport,"accounts.json","Account export","Accounts"),
        new(Bait.BrowserBackup,"Browser Backup.csv","Browser export","Accounts"),
        new(Bait.Portfolio,"Portfolio.csv","Portfolio","Records"),
        new(Bait.ExchangeNotes,"Exchange notes.txt","Exchange notes","Records"),
        new(Bait.TaxRecords,"Tax records.csv","Tax records","Records"),
        new(Bait.Finance,"Personal finances.csv","Personal finances","Records"),
        new(Bait.Savings,"Savings.txt","Savings","Records"),
        new(Bait.CookieText,"cookies.txt","Cookie notes","Sessions"),
        new(Bait.CookieArchive,"cookies.json","Cookie export","Sessions"),
        new(Bait.DiscordNote,"discordtoken.txt","Discord session note","Sessions"),
        new(Bait.DiscordArchive,"Discord Backup.json","Discord backup","Sessions"),
        new(Bait.Sessions,"sessions.csv","Session list","Sessions")
    ]);

    public static Template Get(Bait type)=>All[(int)type];
    public static Bait[] Full()=>All.Select(t=>t.Type).ToArray();
    public static Bait[] Starter()=>[Bait.Wallet,Bait.Passwords,Bait.Notes];

    // The marker is reproducible from its private inventory entry. Preserve the
    // first three byte formats so upgrading never invalidates old ownership.
    internal static byte[] Contents(Marker marker)
    {
        var type=marker.Type;
        var t=Get(type);
        string id=marker.Token.ToString("N");
        if(type is Bait.Wallet or Bait.Passwords or Bait.Notes)
            return Encoding.UTF8.GetBytes($"PhantomGuard protection marker • {t.Label}\r\nSynthetic data only. This file contains no usable credentials.\r\n{id}\r\n");
        string account="archive-"+id[..5]+"@example.invalid";
        if(t.Family=="Sessions")
        {
            // These are offline exports in the decoy folder. Never read or imitate
            // an installed application's live storage or produce usable tokens.
            const string note="Synthetic PhantomGuard marker";
            return type switch
            {
                Bait.CookieArchive=>JsonSerializer.SerializeToUtf8Bytes(new {
                    cookies=new[]{new {domain="example.invalid",name="archive",value="[removed]",expired=true}},
                    note,reference=id}),
                Bait.DiscordArchive=>JsonSerializer.SerializeToUtf8Bytes(new {
                    profile="archive-"+id[..5],session="expired",token="[removed]",note,reference=id}),
                Bait.CookieText=>Encoding.UTF8.GetBytes($"Cookie backup\r\nSite: example.invalid\r\nSession: [expired]\r\n\r\n{note} {id}\r\n"),
                Bait.DiscordNote=>Encoding.UTF8.GetBytes($"Discord / desktop backup\r\nAccount: {account}\r\nToken: [revoked]\r\n\r\n{note} {id}\r\n"),
                _=>Encoding.UTF8.GetBytes($"service,account,status,notes\r\nexample.invalid,{account},expired,{note} {id}\r\n")
            };
        }
        string text;
        if(t.Family=="Wallets")
        {
            // Deliberately incomplete, with non-word placeholders. Never a real key.
            string[] words=["valley","river","stone","field","hill","clock","lunar","bridge",
                "ocean","tunnel","snow","north","timber","apple","garden","cloud"];
            string Word(int index)=>index is 4 or 10?"[missing]":words[Convert.ToInt32(id[index].ToString(),16)];
            string line=string.Join(' ',Enumerable.Range(0,12).Select(Word));
            text=$"{t.Label} • backup copy\r\n\r\n{line}\r\n\r\nIncomplete copy / test wallet";
        }
        else if(t.Family=="Recovery")
            text=$"{t.Label}\r\n{account}\r\n\r\n"+string.Join("\r\n",Enumerable.Range(0,4)
                .Select(i=>$"{i+1}. {id.Substring(i*6,4).ToUpperInvariant()}-XXXX   (expired)"));
        else if(t.File.EndsWith(".json",StringComparison.Ordinal))
            return JsonSerializer.SerializeToUtf8Bytes(new {items=new[]{new {name="Archive",url="https://example.invalid/",account}},
                note="Synthetic PhantomGuard marker",reference=id},new JsonSerializerOptions{WriteIndented=true});
        else if(t.File.EndsWith(".csv",StringComparison.Ordinal))
            text=t.Family=="Accounts"
                ?$"name,url,username,password,notes\r\nArchive,https://example.invalid/,{account},[removed],backup\r\n,,,,Synthetic PhantomGuard marker {id}"
                :$"category,year,amount,currency,reference\r\n{t.Label},2025,137.80,EUR,estimate\r\nReserve,2025,412.50,EUR,Synthetic PhantomGuard marker {id}";
        else text=$"{t.Label}\r\nQuarterly review\r\n\r\nArchive reference {id[..8]}\r\nCheck balances against year-end statements.";
        if(!t.File.EndsWith(".csv",StringComparison.Ordinal))text+=$"\r\n\r\nSynthetic PhantomGuard marker {id}";
        return Encoding.UTF8.GetBytes(text+"\r\n");
    }
}
