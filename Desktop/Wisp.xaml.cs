using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;

namespace PhantomGuard.Desktop;
public partial class Wisp:UserControl
{
    bool playing;
    internal bool Resting {get;}
    public Wisp():this(false) {}
    internal Wisp(bool resting)
    {
        InitializeComponent();
        Resting=resting;
        if(resting)
        {
            Rise.Y=10;
            Sway.Angle=-8;
            Spirit.Opacity=.82;
            Eyes.Visibility=Visibility.Hidden;
            Rest.Visibility=Visibility.Visible;
        }
        Unloaded+=(_,_)=>Animate(false);
    }

    static DoubleAnimation Move(double from,double to,double seconds)
    {
        var a=new DoubleAnimation(from,to,TimeSpan.FromSeconds(seconds)) {
            AutoReverse=true,RepeatBehavior=RepeatBehavior.Forever,
            EasingFunction=new SineEase{EasingMode=EasingMode.EaseInOut}
        };
        Timeline.SetDesiredFrameRate(a,60);
        return a;
    }
    public void Animate(bool enabled)
    {
        if(playing==enabled)return;
        playing=enabled;
        Rise.BeginAnimation(TranslateTransform.YProperty,!enabled?null:Resting?Move(9,15,3.9):Move(-8,7,2.4));
        Sway.BeginAnimation(RotateTransform.AngleProperty,!enabled?null:Resting?Move(-8,-5,6.1):Move(-4,3,4.7));
        Flutter.BeginAnimation(RotateTransform.AngleProperty,!enabled?null:Resting?Move(-2,3,3.7):Move(-8,6,1.72));
        Arm();
        Look.BeginAnimation(TranslateTransform.XProperty,enabled&&!Resting?Move(-3,4,3.2):null);
        UiMotion(enabled&&!Resting);
        if(!enabled||Resting)
        {
            Blink.BeginAnimation(ScaleTransform.ScaleYProperty,null);
            StopReaction();
            return;
        }
        var blink=new DoubleAnimationUsingKeyFrames {RepeatBehavior=RepeatBehavior.Forever,Duration=TimeSpan.FromSeconds(14.8)};
        foreach(double start in new[]{3.1,8.35,8.72,12.95})
        {
            blink.KeyFrames.Add(new DiscreteDoubleKeyFrame(1,TimeSpan.FromSeconds(start)));
            blink.KeyFrames.Add(new SplineDoubleKeyFrame(.08,TimeSpan.FromSeconds(start+.09),new KeySpline(.4,0,.8,1)));
            blink.KeyFrames.Add(new SplineDoubleKeyFrame(1,TimeSpan.FromSeconds(start+.25),new KeySpline(.2,0,.25,1)));
        }
        Timeline.SetDesiredFrameRate(blink,60);
        Blink.BeginAnimation(ScaleTransform.ScaleYProperty,blink);
    }

    void UiMotion(bool enabled)
    {
        UiPulse(LeftEye,enabled);
        UiPulse(RightEye,enabled);
        static void UiPulse(FrameworkElement element,bool active)
        {
            Ambience.Loop(element,OpacityProperty,.69,1,1.86,active);
        }
    }

    void Arm()=>Wave.BeginAnimation(RotateTransform.AngleProperty,!playing?null:Resting?Move(7,11,4.2):Move(-6,6,2.56));

    int gesture;
    Point target;
    long lastLook;
    internal double GazeX=>Gaze.X;
    // Positions come only from the mascot button while the pointer is over it.
    internal void Follow(Point? point)
    {
        if(!playing||Resting)return;
        var now=Environment.TickCount64;
        if(point!=null&&(now-lastLook<16||ActualWidth<1||ActualHeight<1))return;
        var next=point is Point p?new Point(Math.Clamp(14*(p.X/ActualWidth-.45),-7,7),
            Math.Clamp(10*(p.Y/ActualHeight-.44),-5,5)):new Point();
        if(next==target||point!=null&&(next-target).Length<.65)return;
        lastLook=now;
        target=next;
        void Ease(DependencyProperty property,double to)
        {
            var motion=new DoubleAnimation((double)Gaze.GetValue(property),to,TimeSpan.FromMilliseconds(point==null?350:170)){
                EasingFunction=new QuadraticEase{EasingMode=EasingMode.EaseOut}};
            Timeline.SetDesiredFrameRate(motion,60);
            Gaze.BeginAnimation(property,motion);
        }
        Ease(TranslateTransform.XProperty,next.X);
        Ease(TranslateTransform.YProperty,next.Y);
    }

    internal double ReactionHeight=>Hop.Y;
    internal double SleeveAngle=>Greeting.Angle;
    internal bool Reacting=>Hop.HasAnimatedProperties;
    void StopReaction()
    {
        target=default;
        Gaze.BeginAnimation(TranslateTransform.XProperty,null);
        Gaze.BeginAnimation(TranslateTransform.YProperty,null);
        Hop.BeginAnimation(TranslateTransform.YProperty,null);
        Nod.BeginAnimation(TranslateTransform.YProperty,null);
        Tilt.BeginAnimation(RotateTransform.AngleProperty,null);
        ScarfLift.BeginAnimation(RotateTransform.AngleProperty,null);
        Greeting.BeginAnimation(RotateTransform.AngleProperty,null);
        Eyes.BeginAnimation(OpacityProperty,null);
        Rest.BeginAnimation(OpacityProperty,null);
        Happy.BeginAnimation(OpacityProperty,null);
    }

    // Reactions have their own transforms, so breathing and floating never
    // restart. A second tap takes its starting sample from the current pose.
    static void Gesture(DependencyObject target,DependencyProperty property,params (int ms,double value)[] points)
    {
        var animation=new DoubleAnimationUsingKeyFrames{FillBehavior=FillBehavior.Stop};
        animation.KeyFrames.Add(new DiscreteDoubleKeyFrame((double)target.GetValue(property),KeyTime.FromTimeSpan(TimeSpan.Zero)));
        foreach(var (ms,value) in points)
            animation.KeyFrames.Add(new SplineDoubleKeyFrame(value,KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(ms)),new KeySpline(.35,0,.35,1)));
        Timeline.SetDesiredFrameRate(animation,60);
        ((IAnimatable)target).BeginAnimation(property,animation,HandoffBehavior.SnapshotAndReplace);
    }
    public void Cheer()
    {
        if(!playing)return;
        var y=TranslateTransform.YProperty;
        var angle=RotateTransform.AngleProperty;
        int pose=gesture++%4;
        double energy=Resting?.42:1;
        double turn=energy*(pose switch{0=>-7,1=>10,2=>-5,_=>6});
        // A small dip precedes lift. The hood follows the torso, then the scarf
        // overshoots as the body settles. The resting pose stays close to idle.
        Gesture(Hop,y,(115,4*energy),(350,(pose==2?-13:-9)*energy),(660,2*energy),(980,-1*energy),(1330,0));
        Gesture(Nod,y,(150,3*energy),(395,-2*energy),(650,pose==3?6*energy:2*energy),(1040,0));
        Gesture(Tilt,angle,(145,-turn*.28),(415,turn),(780,pose==1?-turn*.65:turn*.5),(1260,0));
        Gesture(ScarfLift,angle,(185,-4*energy),(457,10*energy),(755,-6*energy),(1040,2*energy),(1440,0));
        if(pose==0||pose==2)
            Gesture(Greeting,angle,(125,5*energy),(340,-32*energy),(524,-7*energy),(722,-28*energy),(975,3*energy),(1250,0));
        else
            Gesture(Greeting,angle,(195,5*energy),(440,-17*energy),(715,-13*energy),(1100,0));
        double grin=pose==1?0:1;
        Gesture(Resting?Rest:Eyes,OpacityProperty,(140,1),(255,1-grin),(807,1-grin),(978,1));
        Gesture(Happy,OpacityProperty,(140,0),(255,grin),(807,grin),(978,0));
    }
}
