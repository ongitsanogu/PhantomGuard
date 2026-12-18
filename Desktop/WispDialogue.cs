// SPDX-License-Identifier: GPL-3.0-only
namespace PhantomGuard.Desktop;

// Keep only shuffled indices between dashboard visits. No dialogue history
// is written to the user's profile.
internal sealed class WispDialogue
{
    sealed class Deck(params string[] lines)
    {
        readonly int[] order=Enumerable.Range(0,lines.Length).ToArray();
        int next=lines.Length,previous=-1;
        public int Count=>lines.Length;
        public string Draw()
        {
            if(next==order.Length)
            {
                Random.Shared.Shuffle(order);
                if(order[0]==previous)(order[0],order[^1])=(order[^1],order[0]);
                next=0;
            }
            previous=order[next++];
            return lines[previous];
        }
    }

    readonly Deck awake=new(
        "You saw me blink, didn’t you?",
        "Careful with the hood. It took me all night to get that point right.",
        "I saved you a spot by the little purple lights.",
        "If anyone asks, that was a perfectly controlled landing.",
        "I tried walking once. Floating suits me better.",
        "My scarf has its own ideas about gravity.",
        "I can see the cursor from inside my hood.",
        "The big ring is slow. The little one thinks it’s in a race.",
        "That tiny shield on my scarf? I polished it myself.",
        "I’m practicing my wave. Was that one better?",
        "The lights behind me look like a city through the fog.",
        "I was counting the dust motes. Now I have to start over.",
        "Oh, good. I was hoping you’d come back.",
        "Give me a second. I’m untangling my shadow.",
        "I’m mostly hood, a little mist, and two very curious eyes.",
        "I thought I heard footsteps. Probably the keyboard.",
        "There’s a draft coming from the Recycle Bin.",
        "A ghost’s favorite shortcut? Escape.",
        "I can drift through walls. Folder permissions are another story.",
        "I keep a spare moon in my pocket for cloudy nights.",
        "I waved at my reflection. It waved first.",
        "A tiny bit of fog makes the whole place feel like home.",
        "I don’t need a chair, but I appreciate the thought.",
        "I tried hiding in the taskbar. The scarf gave me away.",
        "The quiet between clicks is my favorite sound.",
        "I’ll trade you one wave for one more click.",
        "I’ve never met a ceiling I couldn’t accidentally bump into.",
        "My hood has pockets. I’m still figuring out how many.",
        "A blink is just a very short nap.",
        "Sometimes I turn around to see who’s carrying my shadow.",
        "If I drift a bit to the left, the whole room looks different.",
        "I’m small enough to fit in the tray. Just barely.",
        "The red scarf was my idea.",
        "I’m getting pretty good at looking mysterious.",
        "The dots behind me make a terrible map. I’ve tried.",
        "You can pick my decoy files one at a time in Settings.",
        "Please keep real recovery words out of my decoy folder.",
        "My cookie files are pretend. I’d still like a real biscuit.",
        "A backup app can open a decoy too. Check the details in Activity.",
        "Try Test sensors to give me a harmless file to watch.");
    readonly Deck sleeping=new(
        "Just resting my eyes. Monitoring is paused.",
        "Five more minutes? You can resume monitoring whenever you’re ready.",
        "The scarf doubles as a blanket. I’m off watch for now.",
        "I’m floating in my sleep again. Monitoring is still paused.",
        "A little quieter, please. I’m off duty.",
        "That tickles. Use Resume monitoring when you want me back on watch.",
        "I’m dreaming of a much bigger hood. Checks are paused.",
        "My eyes are closed, and so is my shift. Resume to restart checks.",
        "I heard that click in my dream. I’m still off watch.",
        "Just drifting for now. You decide when monitoring resumes.");

    internal int Count(bool resting)=>(resting?sleeping:awake).Count;
    internal string Next(bool resting)=>(resting?sleeping:awake).Draw();
}
