// SPDX-License-Identifier: GPL-3.0-only
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using static PhantomGuard.Desktop.Ui;

namespace PhantomGuard.Desktop;

internal sealed partial class MainWindow
{
    readonly TranslateTransform selection=new(14,0);
    readonly Border outgoing=new(){
        HorizontalAlignment=HorizontalAlignment.Left,VerticalAlignment=VerticalAlignment.Top,
        Margin=new Thickness(30,0,0,0),IsHitTestVisible=false
    };

    void PlaceSelection(bool animate)
    {
        if(!nav.TryGetValue(current,out var active)||active.ActualHeight<=0)return;
        double target=active.TranslatePoint(new Point(0,(active.ActualHeight-19)/2),workspace).Y;
        double from=selection.Y;
        selection.BeginAnimation(TranslateTransform.YProperty,null);
        selection.Y=target;
        if(animate)
            selection.BeginAnimation(TranslateTransform.YProperty,Tween(from,target,255));
    }

    void PrepareTransition(bool animate)
    {
        // Keep only the visible slice of the old view, without a second focusable
        // control tree or a synchronous screenshot on the UI thread.
        double opacity=page.Opacity;
        ResetEntry(page);
        ResetEntry(heading);
        // A second click may arrive before the first destination has appeared.
        // Continue from the brighter view instead of flashing an empty frame.
        if(animate&&outgoing.Background!=null&&outgoing.Opacity>opacity)return;
        ClearOutgoing();
        if(!animate||opacity<.12||page.Content is not FrameworkElement old)return;
        double h=Math.Min(scroll.ViewportHeight,old.ActualHeight-scroll.VerticalOffset);
        if(h<=0||old.ActualWidth<=0)return;
        outgoing.Width=old.ActualWidth;
        outgoing.Height=h;
        outgoing.Opacity=opacity;
        outgoing.Background=new VisualBrush(old){
            AutoLayoutContent=false,ViewboxUnits=BrushMappingMode.Absolute,
            Viewbox=new Rect(0,scroll.VerticalOffset,old.ActualWidth,h),Stretch=Stretch.Fill
        };
    }

    void RevealPage(int direction)
    {
        if(outgoing.Background is {} source)
        {
            var fade=Tween(outgoing.Opacity,0,145);
            fade.EasingFunction=new SineEase{EasingMode=EasingMode.EaseInOut};
            fade.Completed+=(_,_)=>{if(outgoing.Background==source)ClearOutgoing();};
            outgoing.BeginAnimation(OpacityProperty,fade);
        }
        // A short lead for the outgoing view keeps the two sets of text apart.
        var reveal=new DoubleAnimationUsingKeyFrames{FillBehavior=FillBehavior.Stop};
        reveal.KeyFrames.Add(new DiscreteDoubleKeyFrame(0,TimeSpan.Zero));
        if(outgoing.Background!=null&&outgoing.Opacity>.6)
            reveal.KeyFrames.Add(new DiscreteDoubleKeyFrame(0,TimeSpan.FromMilliseconds(58)));
        reveal.KeyFrames.Add(new SplineDoubleKeyFrame(1,TimeSpan.FromMilliseconds(270),new KeySpline(.18,.65,.25,1)));
        page.BeginAnimation(OpacityProperty,reveal);
        var movement=new TranslateTransform();
        page.RenderTransform=movement;
        movement.BeginAnimation(TranslateTransform.YProperty,Tween(direction*13,0,300));
        Fade(heading,.25,1,210);
        var titleMove=new TranslateTransform();
        heading.RenderTransform=titleMove;
        titleMove.BeginAnimation(TranslateTransform.YProperty,Tween(direction*5,0,230));
    }

    void ClearOutgoing()
    {
        outgoing.Background=null;
        outgoing.BeginAnimation(OpacityProperty,null);
    }

    static void ResetEntry(FrameworkElement element)
    {
        element.BeginAnimation(OpacityProperty,null);
        element.Opacity=1;
        element.RenderTransform=Transform.Identity;
    }

    void StopTransition()
    {
        ClearOutgoing();
        ResetEntry(page);
        ResetEntry(heading);
        selection.BeginAnimation(TranslateTransform.YProperty,null);
    }
}
