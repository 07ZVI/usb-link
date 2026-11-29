using System.Collections.Concurrent;
using System.Text.Json;
namespace Suhang.Desktop;
// The renderer sends intent. Only the independently authenticated core owns
// device authorization and system changes.
internal static class DesktopClient
{
    static readonly BlockingCollection<string> Outbox = StartWriter();

    static BlockingCollection<string> StartWriter()
    {
        var queue = new BlockingCollection<string>();
        var thread = new Thread(() => {
            try {
                foreach (var line in queue.GetConsumingEnumerable()) {
                    Console.Out.WriteLine(line);
                    Console.Out.Flush();
                }
            } catch (IOException) {
            } catch (ObjectDisposedException) { }
        }) { IsBackground = true, Name = "desktop-ipc-writer" };
        thread.Start();
        return queue;
    }

    internal static void Send(object request) => SendRaw(JsonSerializer.Serialize(request));
    internal static void SendRaw(string request)
    {
        if (Program.NoBackendReader) { Console.Out.WriteLine(request); Console.Out.Flush(); return; }
        Outbox.Add(request);
    }
}
