// SPDX-License-Identifier: GPL-3.0-only
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;
using static PhantomGuard.Desktop.Ui;

namespace PhantomGuard.Desktop;

// Entirely native geometry. The lighting sits behind the typography and
// the moving parts use separate transforms, rather than a redraw loop.
public sealed class NightSky:FrameworkElement
{
    internal static RadialGradientBrush Light(string color)
    {
        var c=(Color)ColorConverter.ConvertFromString(color);
        var brush=new RadialGradientBrush(c,Color.FromArgb(0,c.R,c.G,c.B));
        brush.GradientStops.Add(new GradientStop(Color.FromArgb((byte)(c.A*.53),c.R,c.G,c.B),.48));
        brush.Freeze();
        return brush;
    }
    protected override void OnRender(DrawingContext dc)
    {
        double w=ActualWidth,h=ActualHeight;
        if(w<=2||h<=2)return;
        var bounds=new Rect(0,0,w,h);
        dc.PushClip(new RectangleGeometry(bounds,12,12));
        dc.DrawRectangle(Paint(Dark),null,bounds);
        double x=.774*w;
        dc.DrawEllipse(Light("#30443860"),null,new Point(x,h*.45),w*.31,h*.8);
        dc.DrawEllipse(Light("#84624A87"),null,new Point(x,h*.51),Math.Min(183,w*.24),h*.63);
        dc.DrawEllipse(Light("#37642139"),null,new Point(x+68,h*.78),w*.19,h*.43);
        var fine=new Pen(Paint("#0A98949B"),.75);
        double step=35;
        for(double i=x-20*step;i<w;i+=step)
            if(i>w*.4)dc.DrawLine(fine,new Point(i,0),new Point(i,h));
        for(double j=h*.5-5*step;j<h;j+=step)dc.DrawLine(fine,new Point(w*.4,j),new Point(w,j));
        var random=new Random(825);
        var grain=new[]{ Paint("#17CDC5D7"),Paint("#19A292BD"),Paint("#24000000"),Paint("#20C2BCC4") };
        // Fine stipple in the halo, with no imported texture or scenery.
        for(int i=0;i<1500;i++)
        {
            double px=w*(.29+random.NextDouble()*.71), py=h*random.NextDouble();
            dc.DrawRectangle(grain[i%4],null,new Rect(px,py,.8,.8));
        }
        var fade=new LinearGradientBrush{StartPoint=new Point(.25,.5),EndPoint=new Point(.66,.5)};
        fade.GradientStops.Add(new GradientStop(Colors.Black,0));
        fade.GradientStops.Add(new GradientStop(Color.FromArgb(0,0,0,0),1));
        dc.DrawRectangle(fade,null,bounds);
        dc.DrawRoundedRectangle(null,new Pen(Paint("#28272C"),1),new Rect(.5,.5,w-1,h-1),12,12);
        dc.Pop();
    }
}

internal sealed class WorkDial:Grid
{
    readonly RotateTransform rotor=new();
    public WorkDial()
    {
        Width=Height=40;
        IsHitTestVisible=false;
        var orbit=new Grid{Width=36,Height=36,RenderTransform=rotor,RenderTransformOrigin=new Point(.5,.5)};
        orbit.Children.Add(new Ellipse{Stroke=Paint("#493D55"),StrokeThickness=1});
        orbit.Children.Add(new Ellipse{Stroke=Paint(Lavender),StrokeThickness=1.8,
            StrokeDashArray=new DoubleCollection{14,16,5,40},StrokeDashCap=PenLineCap.Round});
        orbit.Children.Add(new Ellipse{Fill=Paint("#ED9A91"),Width=5,Height=5,Margin=new Thickness(0,0,-1,0),
            HorizontalAlignment=HorizontalAlignment.Right});
        Children.Add(orbit);
        Children.Add(Glyph("spark",Lavender,18));
        Unloaded+=(_,_)=>Play(false);
    }
    internal void Play(bool enabled)
    {
        if(enabled==rotor.HasAnimatedProperties)return;
        if(!enabled){rotor.BeginAnimation(RotateTransform.AngleProperty,null);return;}
        var spin=new DoubleAnimation(0,360,TimeSpan.FromSeconds(1.9)){RepeatBehavior=RepeatBehavior.Forever};
        Timeline.SetDesiredFrameRate(spin,24);
        rotor.BeginAnimation(RotateTransform.AngleProperty,spin);
    }
}

internal sealed class Ambience:Grid
{
    readonly List<Action<bool>> bindings=new();
    readonly List<FrameworkElement> sparks=new();
    bool moving;
    public Ambience(bool narrow=false)
    {
        IsHitTestVisible=false;
        ClipToBounds=true;
        UseLayoutRounding=false;
        if(!narrow)
        {
            Veil(31,295,49,22,14.3,"#286C626F");
            Veil(187,373,38,-35,11.6,"#225C526A");
            Veil(219,265,54,31,9.3,"#24553B55");
            Dial(250,123,1,25);
            Dial(287,140,-1,50);
            // Stagger the lights around the silhouette, leaving the face clear.
            foreach(var (x,y,size) in new[]{(-143,-34,11),(-106,-76,7),(109,-61,12),(147,24,7),(-130,59,8),(101,75,10)})
            {
                var star=new System.Windows.Shapes.Path{
                    Data=Geometry.Parse("M0,6 Q5.4,5.4 6,0 Q6.6,5.4 12,6 Q6.6,6.6 6,12 Q5.4,6.6 0,6Z"),
                    Stretch=Stretch.Fill,Width=size,Height=size,Fill=Paint(y>0?"#FFBAB2":"#EBDEFF"),
                    Margin=new Thickness(x,y,-x,-y),RenderTransform=new TranslateTransform(),
                    HorizontalAlignment=HorizontalAlignment.Center,VerticalAlignment=VerticalAlignment.Center,
                    Opacity=size>=10?.68:.36};
                sparks.Add(star);
                Children.Add(star);
            }
        }
        else
        {
            Veil(57,208,82,28,8.5,"#18332D3B");
            Veil(90,172,78,-25,13,"#19322B3E");
        }
        var rng=new Random(174);
        var pieces=new Canvas {Width=narrow?188:360,Height=narrow?147:260,VerticalAlignment=VerticalAlignment.Center};
        Children.Add(pieces);
        for(int i=0;i<(narrow?13:30);i++)
        {
            int idx=i;
            var mote=new Ellipse{Width=i%8==0?2.2:1.55,Height=i%8==0?2.2:1.55,Opacity=.35,
                Fill=Paint(i%5==0?"#F09B93":"#E3D8ED")};
            Canvas.SetLeft(mote,rng.NextDouble()*pieces.Width);
            Canvas.SetTop(mote,10+rng.NextDouble()*(pieces.Height-18));
            var drift=new TranslateTransform();
            mote.RenderTransform=drift;
            double seconds=3.1+rng.NextDouble()*6, offset=-rng.NextDouble()*4;
            bindings.Add(on=>{
                Loop(drift,TranslateTransform.YProperty,-8,8,seconds,on,offset);
                Loop(drift,TranslateTransform.XProperty,-5,9,seconds*1.72,on,offset);
                Loop(mote,OpacityProperty,.04,idx%5==0?.86:.62,seconds*.52,on,offset);
            });
            pieces.Children.Add(mote);
        }
        Unloaded+=(_,_)=>Play(false);
    }

    internal void Sparkle()
    {
        if(!moving)return;
        for(int i=0;i<sparks.Count;i++)
        {
            var star=sparks[i];
            var drift=(TranslateTransform)star.RenderTransform;
            void Pulse(DependencyObject target,DependencyProperty property,double peak)
            {
                var p=new DoubleAnimationUsingKeyFrames{FillBehavior=FillBehavior.Stop};
                int delay=i*48;
                p.KeyFrames.Add(new DiscreteDoubleKeyFrame((double)target.GetValue(property),TimeSpan.FromMilliseconds(delay)));
                p.KeyFrames.Add(new SplineDoubleKeyFrame(peak,TimeSpan.FromMilliseconds(delay+300),new KeySpline(.22,0,.2,1)));
                p.KeyFrames.Add(new SplineDoubleKeyFrame((double)((IAnimatable)target).GetAnimationBaseValue(property),
                    TimeSpan.FromMilliseconds(delay+980),new KeySpline(.45,0,.25,1)));
                ((IAnimatable)target).BeginAnimation(property,p);
            }
            Pulse(star,OpacityProperty,1);
            Pulse(drift,TranslateTransform.YProperty,-8-i%3*3);
            Pulse(drift,TranslateTransform.XProperty,Math.Sign(star.Margin.Left)*6);
        }
    }

    void Dial(double size,double radius,double direction,double seconds)
    {
        var dial=new Canvas{Width=size,Height=size,VerticalAlignment=VerticalAlignment.Center,HorizontalAlignment=HorizontalAlignment.Center,
            RenderTransformOrigin=new Point(.5,.5),CacheMode=new BitmapCache()};
        double start=direction>0?-36:24;
        var rotate=new RotateTransform(start);
        dial.RenderTransform=rotate;
        var ring=new Ellipse{Width=2*radius,Height=2*radius,Stroke=Paint(direction>0?"#86584D6A":"#53524F59"),StrokeThickness=.8};
        Canvas.SetLeft(ring,size/2-radius);Canvas.SetTop(ring,size/2-radius);
        dial.Children.Add(ring);
        int ticks=direction>0?96:24;
        for(int i=0;i<ticks;i++)
        {
            double angle=i*2*Math.PI/ticks,cos=Math.Cos(angle),sin=Math.Sin(angle);
            double a=radius-2,b=a-(i%8==0?9:3);
            var point=new Line {X1=size/2+a*cos,Y1=size/2+a*sin,X2=size/2+b*cos,Y2=size/2+b*sin,
                Stroke=Paint(i%8==0?"#A4B8ACCF":"#596E637C"),StrokeThickness=i%8==0?1.35:.85};
            dial.Children.Add(point);
        }
        var glow=new Ellipse{Width=26,Height=26,Fill=NightSky.Light(direction>0?"#ADAC80F5":"#A7FF8078")};
        Canvas.SetLeft(glow,size/2+radius-13);Canvas.SetTop(glow,size/2-13);
        dial.Children.Add(glow);
        var pin=new Ellipse{Width=6,Height=6,Fill=Paint(direction>0?"#DFC6FF":"#E39991")};
        Canvas.SetLeft(pin,size/2+radius-3);Canvas.SetTop(pin,size/2-3);
        dial.Children.Add(pin);
        var tail=new Ellipse{Width=2*radius,Height=2*radius,Stroke=Paint("#A7B3A1D2"),StrokeThickness=1.6,
            StrokeDashArray=new DoubleCollection{21,1200}};
        Canvas.SetLeft(tail,size/2-radius);Canvas.SetTop(tail,size/2-radius);
        dial.Children.Add(tail);
        Children.Add(dial);
        bindings.Add(on=>{
            var spin=new DoubleAnimation(start,start+360*direction,TimeSpan.FromSeconds(seconds)){RepeatBehavior=RepeatBehavior.Forever};
            Timeline.SetDesiredFrameRate(spin,60);
            rotate.BeginAnimation(RotateTransform.AngleProperty,on?spin:null);
        });
    }

    void Veil(double y,double width,double height,double amount,double seconds,string color)
    {
        var drift=new TranslateTransform();
        var veil=new Ellipse{Width=width,Height=height,VerticalAlignment=VerticalAlignment.Top,Fill=NightSky.Light(color),
            Margin=new Thickness(0,y,0,0),RenderTransform=drift,CacheMode=new BitmapCache()};
        Children.Add(veil);
        bindings.Add(on=>{
            Loop(drift,TranslateTransform.XProperty,amount*1.3,-amount*1.4,seconds,on);
            Loop(veil,OpacityProperty,.27,1,seconds*.68,on);
        });
    }
    public static void Loop(IAnimatable target,DependencyProperty property,double start,double end,double seconds,bool enabled,double offset=0)
    {
        if(!enabled){target.BeginAnimation(property,null);return;}
        var a=new DoubleAnimation(start,end,TimeSpan.FromSeconds(seconds)){
            BeginTime=TimeSpan.FromSeconds(offset),AutoReverse=true,RepeatBehavior=RepeatBehavior.Forever,
            EasingFunction=new SineEase{EasingMode=EasingMode.EaseInOut}
        };
        Timeline.SetDesiredFrameRate(a,30);
        target.BeginAnimation(property,a);
    }
    public void Play(bool enabled)
    {
        if(moving==enabled)return;
        moving=enabled;
        if(!enabled)foreach(var star in sparks)
        {
            star.BeginAnimation(OpacityProperty,null);
            star.RenderTransform.BeginAnimation(TranslateTransform.XProperty,null);
            star.RenderTransform.BeginAnimation(TranslateTransform.YProperty,null);
        }
        foreach(var run in bindings)run(enabled);
    }
}
