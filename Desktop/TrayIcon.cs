// SPDX-License-Identifier: GPL-3.0-only
using System.Runtime.InteropServices;
using System.Windows.Interop;

namespace PhantomGuard.Desktop;

// Keep a single Windows notification icon on the existing WPF dispatcher.
// The menu is allocated only while open. No second UI framework runs at sign-in.
internal sealed class TrayIcon : IDisposable
{
    const uint Add=0,Modify=1,Remove=2,SetVersion=4;
    const uint Message=1,Icon=2,Tip=4,Info=16,ShowTip=128;
    const int Callback=0x8000+303;
    const int Select=0x400,KeySelect=0x401,BalloonClicked=0x405,Context=0x7B,MouseMove=0x200;
    const int OpenDashboard=1,ViewActivity=2,ExitApp=3,SelectScan=4,ViewQuarantine=5;
    const uint IconId=1;

    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct Data
    {
        public uint Size;
        public nint Window;
        public uint Id,Flags,CallbackMessage;
        public nint Image;
        [MarshalAs(UnmanagedType.ByValTStr,SizeConst=128)] public string Tooltip;
        public uint State,StateMask;
        [MarshalAs(UnmanagedType.ByValTStr,SizeConst=256)] public string Body;
        public uint Version;
        [MarshalAs(UnmanagedType.ByValTStr,SizeConst=64)] public string Title;
        public uint Options;
        public Guid Identity;
        public nint BalloonIcon;
    }

    [StructLayout(LayoutKind.Sequential)] struct Position {public int X,Y;}
    [DllImport("shell32.dll",ExactSpelling=true)] static extern bool Shell_NotifyIconW(uint action,ref Data data);
    [DllImport("shell32.dll",ExactSpelling=true,CharSet=CharSet.Unicode)] static extern uint ExtractIconExW(string file,int index,nint large,out nint small,uint count);
    [DllImport("user32.dll")] static extern bool DestroyIcon(nint icon);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int RegisterWindowMessage(string name);
    [DllImport("user32.dll")] static extern nint CreatePopupMenu();
    [DllImport("user32.dll")] static extern bool DestroyMenu(nint menu);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern bool AppendMenu(nint menu,uint flags,nuint id,string? text);
    [DllImport("user32.dll")] static extern bool GetCursorPos(out Position p);
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(nint window);
    [DllImport("user32.dll")] static extern int TrackPopupMenu(nint menu,uint flags,int x,int y,int reserved,nint window,nint rect);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern bool PostMessage(nint window,uint id,nint w,nint l);

    readonly HwndSource source;
    readonly int taskbar=RegisterWindowMessage("TaskbarCreated");
    readonly Action open,activity,exit,hover,lost,scan,quarantine;
    readonly nint icon;
    bool disposed,showingMenu;
    string label="PhantomGuard";

    internal TrayIcon(Action show,Action review,Action quit,Action pointer,Action unavailable,Action check,Action held)
    {
        open=show;activity=review;exit=quit;hover=pointer;lost=unavailable;
        scan=check;quarantine=held;
        source=new HwndSource(new HwndSourceParameters("PhantomGuard notifications",1,1){
            WindowStyle=unchecked((int)0x80000000),ExtendedWindowStyle=0x80
        });
        source.AddHook(Receive);
        if(ExtractIconExW(Environment.ProcessPath!,0,0,out icon,1)!=1||icon==0||!Register())
        {
            Dispose();
            throw new InvalidOperationException("Windows notification area unavailable.");
        }
    }

    Data Record(uint flags)=>new()
    {
        Size=(uint)Marshal.SizeOf<Data>(),Window=source.Handle,Id=IconId,Flags=flags,
        CallbackMessage=Callback,Image=icon,Tooltip=label,Body="",Title=""
    };

    bool Register()
    {
        var data=Record(Message|Icon|Tip|ShowTip);
        if(!Shell_NotifyIconW(Add,ref data)&&!Shell_NotifyIconW(Modify,ref data))return false;
        data.Version=4;
        return Shell_NotifyIconW(SetVersion,ref data);
    }

    internal bool Update(string title)
    {
        if(disposed)return false;
        if(label==title)return true;
        label=title;
        var data=Record(Tip|ShowTip);
        return Shell_NotifyIconW(Modify,ref data)||Register();
    }

    internal void Notify(string message,bool warning)
    {
        if(disposed)return;
        var data=Record(Info);
        data.Body=message.Length>250?message[..249]+"…":message;
        data.Title="PhantomGuard";
        data.Options=warning?2u:129u;
        Shell_NotifyIconW(Modify,ref data);
    }

    nint Receive(nint window,int message,nint wParam,nint lParam,ref bool handled)
    {
        if(disposed)return 0;
        if(message==taskbar&&taskbar!=0)
        {
            source.Dispatcher.BeginInvoke(()=>{if(!disposed&&!Register())lost();});
            return 0;
        }
        if(message!=Callback||((uint)lParam>>16)!=IconId)return 0;
        handled=true;
        int code=(int)lParam&0xffff;
        if(code==MouseMove){hover();return 0;}
        source.Dispatcher.BeginInvoke(()=>{
            if(disposed)return;
            switch(code)
            {
                case Select:case KeySelect:open();break;
                case BalloonClicked:activity();break;
                case Context:Menu();break;
            }
        });
        return 0;
    }

    void Menu()
    {
        if(showingMenu||!GetCursorPos(out var p))return;
        var menu=CreatePopupMenu();
        if(menu==0){open();return;}
        showingMenu=true;
        int choice;
        try
        {
            AppendMenu(menu,1,0,label);
            AppendMenu(menu,0x800,0,null);
            AppendMenu(menu,0,OpenDashboard,"&Open PhantomGuard");
            AppendMenu(menu,0,SelectScan,"&Scan a file…");
            AppendMenu(menu,0,ViewActivity,"Review &alerts");
            AppendMenu(menu,0,ViewQuarantine,"View &quarantine");
            AppendMenu(menu,0x800,0,null);
            AppendMenu(menu,0,ExitApp,"&Quit PhantomGuard");
            SetForegroundWindow(source.Handle);
            // Return the chosen command directly. Ignore unrelated window messages.
            choice=TrackPopupMenu(menu,0x100|0x80|2,p.X,p.Y,0,source.Handle,0);
            if(!disposed)PostMessage(source.Handle,0,0,0);
        }
        finally{DestroyMenu(menu);showingMenu=false;}
        if(disposed)return;
        switch(choice)
        {
            case OpenDashboard:open();break;
            case ViewActivity:activity();break;
            case SelectScan:scan();break;
            case ViewQuarantine:quarantine();break;
            case ExitApp:exit();break;
        }
    }

    public void Dispose()
    {
        if(disposed)return;
        disposed=true;
        var data=Record(0);
        Shell_NotifyIconW(Remove,ref data);
        source.RemoveHook(Receive);
        source.Dispose();
        if(icon!=0)DestroyIcon(icon);
    }
}
