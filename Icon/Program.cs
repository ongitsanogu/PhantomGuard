using System.IO;
using System.Windows;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;

static class Program
{
    [STAThread]
    static void Main()
    {
        var resources = (ResourceDictionary)XamlReader.Parse(File.ReadAllText("Desktop/Mark.xaml"));
        int[] sizes = [16,24,32,48,64,128,256];
        using var writer = new BinaryWriter(File.Create("Desktop/Wisp.ico"));
        writer.Write((ushort)0);
        writer.Write((ushort)1);
        writer.Write((ushort)sizes.Length);
        using var bytes = new MemoryStream();
        foreach (var size in sizes)
        {
            var visual = new DrawingVisual();
            using (var context = visual.RenderOpen())
                context.DrawImage((ImageSource)resources["Mark"], new Rect(size*.05,0,size*.9,size));
            var bitmap = new RenderTargetBitmap(size,size,96,96,PixelFormats.Pbgra32);
            bitmap.Render(visual);
            var encoder = new PngBitmapEncoder();
            encoder.Frames.Add(BitmapFrame.Create(bitmap));
            var offset = (int)bytes.Length;
            encoder.Save(bytes);
            writer.Write((byte)size);
            writer.Write((byte)size);
            writer.Write((ushort)0);
            writer.Write((ushort)1);
            writer.Write((ushort)32);
            writer.Write((int)bytes.Length-offset);
            writer.Write(6+16*sizes.Length+offset);
        }
        writer.Write(bytes.ToArray());
    }
}
