using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;
using ShapePath=System.Windows.Shapes.Path;

namespace PhantomGuard.Desktop;

internal static class Ui
{
    internal const string White="#F3F3F5", Dim="#B4B4BD", Quiet="#9A9AA3", Lavender="#C7B9E6",
        Mint="#98C9B2", Amber="#D5B08A", Rose="#E98B8A", Blue="#999FBF", Dark="#000000",
        PanelColor="#040405", Line="#242427", Clear="#00000000";
    static readonly Dictionary<string,Brush> Paints=new();
    public static Brush Paint(string hex)
    {
        if(Paints.TryGetValue(hex,out var found))return found;
        var brush=new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        Paints[hex]=brush;
        return brush;
    }
    static Brush Gradient(string start,string end,double angle)
    {
        var g=new LinearGradientBrush((Color)ColorConverter.ConvertFromString(start),
            (Color)ColorConverter.ConvertFromString(end),angle);
        g.Freeze();return g;
    }
    static readonly Brush PanelFill=Gradient("#070709","#020203",90);
    internal static readonly Brush SelectionFill=Gradient("#15111C","#08070A",10);
    static readonly Brush PrimaryFill=Gradient("#211A2B","#0F0D13",10);
    public static Brush Accent()=>PrimaryFill;

    static readonly Dictionary<string,string> Paths=new()
    {
        ["home"]="M3 9 L12 2 L21 9 V20 Q21 21 20 21 H15 V14 H9 V21 H4 Q3 21 3 20Z",
        ["grid"]="M3 3 H10 V10 H3Z M14 3 H21 V10 H14Z M3 14 H10 V21 H3Z M14 14 H21 V21 H14Z",
        ["shield"]="M12 2 L21 5 V11 Q21 18 12 22 Q3 18 3 11 V5 Z M8.5 11.6 L11 14 L16 9",
        ["pulse"]="M2 12 H7 L10 3 L14 21 L17 12 H22",
        ["box"]="M3 7 H21 V21 H3 Z M2 3 H22 V7 H2 Z M9 11 H15",
        ["history"]="M3 10 A9 9 0 1 1 4.5 17 M3 4 V10 H9 M12 7 V12 L16 14",
        ["net"]="M12 2 A10 10 0 1 0 12 22 A10 10 0 1 0 12 2 M2 12 H22 M12 2 C6 8 6 16 12 22 C18 16 18 8 12 2",
        ["settings"]="M10 2 L14 2 L15 5 L17 6 L20 5 L22 9 L20 11 V13 L22 15 L20 19 L17 18 L15 19 L14 22 H10 L9 19 L7 18 L4 19 L2 15 L4 13 V11 L2 9 L4 5 L7 6 L9 5 Z M12 8.5 A3.5 3.5 0 1 0 12 15.5 A3.5 3.5 0 1 0 12 8.5",
        ["scan"]="M3 9 V5 Q3 3 5 3 H9 M15 3 H19 Q21 3 21 5 V9 M21 15 V19 Q21 21 19 21 H15 M9 21 H5 Q3 21 3 19 V15 M2 12 H22",
        ["radar"]="M21 12 A9 9 0 1 1 12 3 M17 12 A5 5 0 1 1 12 7 M12 12 L20.5 3.5 M12 11 A1 1 0 1 1 12 13 A1 1 0 1 1 12 11",
        ["folder"]="M2 8 V5 Q2 4 3 4 H9 L12 7 H20 Q22 7 22 9 V18 Q22 20 20 20 H4 Q2 20 2 18Z M2 10 H22",
        ["file"]="M5 2 H14 L20 8 V22 H5 Z M14 2 V8 H20 M9 13 H16 M9 17 H13",
        ["lock"]="M5 10 H19 Q20 10 20 11 V20 Q20 21 19 21 H5 Q4 21 4 20 V11 Q4 10 5 10 M7 10 V7 A5 5 0 0 1 17 7 V10 M12 14 V17",
        ["right"]="M9 6 L15 12 L9 18",
        ["arrow"]="M4 12 H20 M14 6 L20 12 L14 18",
        ["up"]="M6 18 L18 6 M7 6 H18 V17",
        ["play"]="M6 4 L20 12 L6 20 Z",
        ["pause"]="M8 5 V19 M16 5 V19",
        ["stop"]="M4 4 H20 V20 H4Z",
        ["close"]="M5 5 L19 19 M19 5 L5 19",
        ["check"]="M4 12 L10 18 L20 6",
        ["plus"]="M4 12 H20 M12 4 V20",
        ["bell"]="M5 10 Q5 4 12 4 Q19 4 19 10 V13 L21 17 H3 L5 13 Z M10 20 Q12 23 14 20 M12 2 V4",
        ["help"]="M12 2 A10 10 0 1 0 12 22 A10 10 0 1 0 12 2 M9 9 C9 4.5 16 5.2 15 9 C14.5 11 12 11 12 13.5 M12 17 V17.4",
        ["warn"]="M11 3 Q12 1 13 3 L22 19 Q23 21 21 21 H3 Q1 21 2 19 Z M12 9 V13 M12 17 V17.4",
        ["refresh"]="M3 10 A9 9 0 0 1 19 6 L21 9 M21 3 V9 H15 M21 14 A9 9 0 0 1 5 18 L3 15 M3 21 V15 H9",
        ["export"]="M12 15 V2 M7 7 L12 2 L17 7 M3 14 V20 Q3 21 4 21 H20 Q21 21 21 20 V14",
        ["power"]="M12 2 V11 M7 5 A9 9 0 1 0 17 5",
        ["screen"]="M2 4 H22 V17 H2Z M12 17 V21 M8 21 H16",
        ["spark"]="M10 3 Q11 12 19 13 Q11 14 10 22 Q9 14 1 13 Q9 12 10 3 M19 2 V8 M16 5 H22",
        ["search"]="M10 3 A7 7 0 1 0 10 17 A7 7 0 1 0 10 3 M15 15 L21 21",
        ["target"]="M12 3 A9 9 0 1 0 12 21 A9 9 0 1 0 12 3 M12 8 A4 4 0 1 0 12 16 A4 4 0 1 0 12 8 M12 1 V5 M12 19 V23 M1 12 H5 M19 12 H23",
        ["eye"]="M2 12 Q12 -3 22 12 Q12 27 2 12 M12 9 A3 3 0 1 0 12 15 A3 3 0 1 0 12 9",
        ["moon"]="M20 14 A9 9 0 0 1 10 3 A9 9 0 1 0 20 14",
        ["min"]="M4 12 H20",["max"]="M5 5 H19 V19 H5Z",["restore"]="M4 8 H16 V20 H4 Z M8 8 V4 H20 V16 H16"
    };

    static readonly Dictionary<string,Geometry> Shapes=new();
    public static FrameworkElement Glyph(string key,string color=White,double size=20)
    {
        if(!Shapes.TryGetValue(key,out var geometry))
        {
            geometry=Geometry.Parse(Paths[key]);geometry.Freeze();Shapes.Add(key,geometry);
        }
        var shape=new ShapePath { Data=geometry,Stroke=Paint(color),StrokeThickness=1.8,StrokeLineJoin=PenLineJoin.Round,
            StrokeStartLineCap=PenLineCap.Round,StrokeEndLineCap=PenLineCap.Round };
        var canvas=new Canvas{Width=24,Height=24};
        canvas.Children.Add(shape);
        return new Viewbox {Width=size,Height=size,Child=canvas,VerticalAlignment=VerticalAlignment.Center};
    }

    public static TextBlock Text(string text,double size=14,string color=White,bool bold=false,bool wrap=false)
    {
        var block=new TextBlock {Text=text,Foreground=Paint(color),FontSize=size,FontWeight=bold?FontWeights.SemiBold:FontWeights.Normal,
            TextWrapping=wrap?TextWrapping.Wrap:TextWrapping.NoWrap,VerticalAlignment=VerticalAlignment.Center};
        if(bold&&size>=18)
            AutomationProperties.SetHeadingLevel(block,size>=23?AutomationHeadingLevel.Level1:AutomationHeadingLevel.Level2);
        // A fixed-width rule distinguishes warning guidance even in grayscale.
        // Keep status values and compact buttons aligned with adjacent columns.
        if(wrap&&size==14&&color is Amber or Rose)
        {
            var rule=new LinearGradientBrush{MappingMode=BrushMappingMode.Absolute,
                StartPoint=new Point(0,0),EndPoint=new Point(3,0)};
            var accent=((SolidColorBrush)Paint(color)).Color;
            rule.GradientStops.Add(new GradientStop(accent,0));
            rule.GradientStops.Add(new GradientStop(accent,.7));
            rule.GradientStops.Add(new GradientStop(Colors.Transparent,.7));
            rule.Freeze();
            block.Background=rule;
            block.Padding=new Thickness(10,0,0,0);
        }
        return block;
    }

    public static T Space<T>(this T element,double l=0,double t=0,double r=0,double b=0) where T:FrameworkElement
    {element.Margin=new Thickness(l,t,r,b);return element;}

    public static StackPanel Stack(params UIElement[] elements)
    {
        var panel=new StackPanel{VerticalAlignment=VerticalAlignment.Center};
        foreach(var e in elements)panel.Children.Add(e);
        return panel;
    }
    public static StackPanel Row(params UIElement[] elements)
    {
        var panel=Stack(elements);panel.Orientation=Orientation.Horizontal;return panel;
    }
    public static Grid Pair(UIElement first,UIElement right,bool autoLeft=false)
    {
        var panel=new Grid();
        var star=new GridLength(1,GridUnitType.Star);
        panel.ColumnDefinitions.Add(new ColumnDefinition{Width=autoLeft?GridLength.Auto:star});
        panel.ColumnDefinitions.Add(new ColumnDefinition{Width=autoLeft?star:GridLength.Auto});
        Grid.SetColumn(right,1);
        panel.Children.Add(first);panel.Children.Add(right);return panel;
    }
    public static Grid Columns(params FrameworkElement[] parts)
    {
        var g=new Grid();
        for(int i=0;i<parts.Length;i++)
        {
            g.ColumnDefinitions.Add(new ColumnDefinition());
            Grid.SetColumn(parts[i],i);
            parts[i].Margin=new Thickness(i==0?0:7,0,i==parts.Length-1?0:7,0);
            g.Children.Add(parts[i]);
        }
        return g;
    }
    public static Border Card(UIElement content,double pad=20,string fill=PanelColor,string edge=Line,double radius=10) =>
        new(){Child=content,Background=fill==PanelColor?PanelFill:Paint(fill),CornerRadius=new CornerRadius(radius),BorderBrush=Paint(edge),
            BorderThickness=new Thickness(edge==Clear?0:1),Padding=new Thickness(pad)};
    public static Border Token(string glyph,string color=Lavender,double size=38)
    {
        var box=Card(Glyph(glyph,color,size*.53),0,"#14"+color[1..],Clear,8);
        box.Width=box.Height=size;box.VerticalAlignment=VerticalAlignment.Center;
        return box;
    }
    public static Border Badge(string text,string color=Mint)
    {
        var badge=Card(Text(text,12,color,true),0,"#14"+color[1..],Clear,12);
        badge.Padding=new Thickness(10,4,10,5);
        badge.HorizontalAlignment=HorizontalAlignment.Left;badge.VerticalAlignment=VerticalAlignment.Center;
        return badge;
    }
    public static Border Rule()=>new Border{Height=1,Background=Paint(Line)};
    public static Button Clickable(UIElement content,string label,Action action,bool bare=false)
    {
        var button=new Button{Content=content,VerticalContentAlignment=VerticalAlignment.Center};
        if(bare){button.Background=Paint(Clear);button.BorderThickness=new Thickness(0);button.Padding=new Thickness(9);}
        button.Click+=(_,_)=>action();
        button.MouseEnter+=FadeHover;
        button.MouseLeave+=FadeHover;
        AutomationProperties.SetName(button,label);
        return button;
    }
    static void FadeHover(object sender,System.Windows.Input.MouseEventArgs e)
    {
        var button=(Button)sender;
        if(Window.GetWindow(button) is not MainWindow {Motion:true} ||
           button.Template?.FindName("Wash",button) is not Border wash)return;
        // The trigger owns the resting opacity. Sample a running fade on rapid reversals.
        bool over=button.IsMouseOver;
        double from=wash.Opacity;
        if(from==(over?1:0))from=over?0:1;
        var fade=new DoubleAnimation(from,over?1:0,TimeSpan.FromMilliseconds(over?145:210)){
            EasingFunction=new QuadraticEase{EasingMode=EasingMode.EaseOut},FillBehavior=FillBehavior.Stop};
        wash.BeginAnimation(UIElement.OpacityProperty,fade);
    }
    public static Button ActionButton(string caption,Action action,string? glyph=null,bool primary=false,bool bare=false,string color=White)
    {
        var text=Text(caption,14,color,true);
        var button=Clickable(glyph==null?text:Row(Glyph(glyph,color,17).Space(r:8),text),caption,action,bare);
        if(primary){button.Background=Accent();button.BorderBrush=Paint("#716283");}
        button.VerticalAlignment=VerticalAlignment.Center;
        return button;
    }

    public static Button Small(string icon,string caption,Action action,string color=Dim,double size=18)
    {
        var b=Clickable(Glyph(icon,color,size),caption,action,true);
        b.ToolTip=caption;
        b.VerticalAlignment=VerticalAlignment.Center;
        return b;
    }
    public static FrameworkElement TitlePair(string title,string body,double size=15)=>Stack(
        Text(title,size,White,true,true),Text(body,13,Dim,false,true).Space(t:4));

    public static FrameworkElement Setting(string icon,string label,string note,FrameworkElement button,string color=Lavender)
    {
        var token=Token(icon,color,36);
        if(button is Button control&&string.IsNullOrEmpty(AutomationProperties.GetHelpText(control)))
            AutomationProperties.SetHelpText(control,label+" — "+note);
        var row=Pair(Pair(token.Space(r:13),TitlePair(label,note,14).Space(r:14),true),button).Space(0,13,0,13);
        row.Background=Paint(Clear);
        Nudge(row,token,2);
        return row;
    }

    public static DoubleAnimation Tween(double from,double to,int milliseconds)=>
        new(from,to,TimeSpan.FromMilliseconds(milliseconds)){
            EasingFunction=new CubicEase{EasingMode=EasingMode.EaseOut},FillBehavior=FillBehavior.Stop};
    public static void Fade(UIElement element,double from,double to,int milliseconds)=>
        element.BeginAnimation(UIElement.OpacityProperty,Tween(from,to,milliseconds));

    public static void Nudge(FrameworkElement owner,FrameworkElement detail,double distance)
    {
        var move=new TranslateTransform();
        detail.RenderTransform=move;
        void Update()
        {
            double from=move.X;
            bool enabled=Window.GetWindow(owner) is MainWindow {Motion:true} && owner.IsEnabled;
            bool active=enabled&&(owner.IsMouseOver||owner.IsKeyboardFocusWithin);
            double target=active?distance:0;
            move.X=target;
            move.BeginAnimation(TranslateTransform.XProperty,
                enabled?Tween(from,target,active?160:215):null);
        }
        owner.MouseEnter+=(_,_)=>Update();
        owner.MouseLeave+=(_,_)=>Update();
        owner.IsKeyboardFocusWithinChanged+=(_,_)=>Update();
    }

    public static Button Switch(bool on,string name,Action<bool> changed)
    {
        var knob=new Ellipse{Width=16,Height=16,Fill=Paint(on?"#100E14":"#B4B4BD"),HorizontalAlignment=on?HorizontalAlignment.Right:HorizontalAlignment.Left};
        var track=Card(knob,4,on?"#A392C4":"#303035",Clear,12);
        track.Width=44;track.Height=24;
        var b=Clickable(track,name+(on?" on":" off"),()=>changed(!on),true);
        Nudge(b,knob,on?-2:2);
        b.Padding=new Thickness(3);
        b.VerticalAlignment=VerticalAlignment.Center;
        return b;
    }
    public static void Enter(FrameworkElement element)
    {
        var transform=new TranslateTransform();
        element.RenderTransform=transform;
        var ease=new CubicEase{EasingMode=EasingMode.EaseOut};
        transform.BeginAnimation(TranslateTransform.YProperty,new DoubleAnimation(9,0,TimeSpan.FromMilliseconds(225)) {EasingFunction=ease,FillBehavior=FillBehavior.Stop});
        element.BeginAnimation(UIElement.OpacityProperty,new DoubleAnimation(.2,1,TimeSpan.FromMilliseconds(220)) {EasingFunction=ease,FillBehavior=FillBehavior.Stop});
    }
}
