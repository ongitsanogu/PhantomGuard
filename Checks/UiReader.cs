// SPDX-License-Identifier: GPL-3.0-only
using PhantomGuard.Guard;

internal sealed class UiReader : IReaderHold,IReaderNetwork,IReviewedExit
{
    public int Disposals {get;private set;}
    public bool Alive {get;private set;}=true;
    public bool EndAndConfirm(){Alive=false;return true;}
    public bool Unique()=>true;
    public bool Installed()=>true;
    public void Resume(){}
    public void Dispose()=>Disposals++;
}
