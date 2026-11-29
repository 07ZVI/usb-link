namespace Suhang.Desktop.DiskUsage;

internal sealed record ExtensionStat(
    string Extension,
    string DisplayName,
    FileCategory Category,
    long Size,
    long FileCount,
    DateTime LastWriteUtc)
{
    internal long AverageSize => FileCount > 0 ? Size / FileCount : 0;
    internal bool Filterable => Extension != "*";
    internal string FilterToken => Extension == "" ? "none" : Extension;
}

internal static class ExtensionSummary
{
    internal static IReadOnlyList<ExtensionStat> Build(DiskNode root)
    {
        var map = new Dictionary<string, (long Size, long Count, DateTime LastWriteUtc)>(StringComparer.OrdinalIgnoreCase);
        void Add(string ext, long size, long count, DateTime write)
        {
            if (count <= 0 && size <= 0) return;
            map.TryGetValue(ext, out var cur);
            map[ext] = (cur.Size + size, cur.Count + count, write > cur.LastWriteUtc ? write : cur.LastWriteUtc);
        }

        lock (root.Gate)
        {
            if (root.Kind == NodeKind.File)
            {
                Add(root.Extension.Length > 0 ? root.Extension : "", root.Size, Math.Max(1, root.FileCount), root.LastWriteUtc);
            }
            else if (root.Kind == NodeKind.Directory)
            {
                var stack = new Stack<DiskNode>();
                stack.Push(root);
                while (stack.TryPop(out var n))
                {
                    foreach (var c in n.Children)
                    {
                        switch (c.Kind)
                        {
                            case NodeKind.Directory:
                                stack.Push(c);
                                break;
                            case NodeKind.File:
                                if (c.Issue == NodeIssue.Link) break;
                                Add(c.Extension.Length > 0 ? c.Extension : "", c.Size, Math.Max(1, c.FileCount), c.LastWriteUtc);
                                break;
                            case NodeKind.Aggregate:
                                if (c.ExtensionStats is { Count: > 0 } stats)
                                {
                                    foreach (var (ext, s) in stats)
                                        Add(ext, s.Size, s.Count, s.LastWriteUtc);
                                }
                                else if (c.Size > 0 || c.FileCount > 0)
                                {
                                    Add("*", c.Size, c.FileCount, c.LastWriteUtc);
                                }
                                break;
                        }
                    }
                }
            }
        }

        var list = new List<ExtensionStat>(map.Count);
        foreach (var (ext, stat) in map)
        {
            var display = ext switch
            {
                "" => "無副檔名",
                "*" => "其他小檔案",
                _ => ext.ToLowerInvariant()
            };
            var category = ext is "" or "*" ? FileCategory.Other : FileCategories.Classify(ext);
            list.Add(new ExtensionStat(ext.ToLowerInvariant(), display, category, stat.Size, stat.Count, stat.LastWriteUtc));
        }

        list.Sort((a, b) =>
        {
            var bySize = b.Size.CompareTo(a.Size);
            if (bySize != 0) return bySize;
            var byCount = b.FileCount.CompareTo(a.FileCount);
            if (byCount != 0) return byCount;
            return string.Compare(a.DisplayName, b.DisplayName, StringComparison.OrdinalIgnoreCase);
        });
        return list;
    }

    internal static IReadOnlyList<DiskNode> TopFiles(DiskNode root, string extension, int limit = 12)
    {
        if (limit <= 0 || extension == "*") return Array.Empty<DiskNode>();
        var heap = new PriorityQueue<DiskNode, long>();
        lock (root.Gate)
        {
            var stack = new Stack<DiskNode>();
            stack.Push(root);
            while (stack.TryPop(out var n))
            {
                foreach (var c in n.Children)
                {
                    if (c.Kind == NodeKind.Directory) stack.Push(c);
                    else if (c.Kind == NodeKind.File && c.Size > 0 &&
                             string.Equals(c.Extension, extension, StringComparison.OrdinalIgnoreCase))
                    {
                        if (heap.Count < limit) heap.Enqueue(c, c.Size);
                        else if (heap.TryPeek(out _, out var least) && c.Size > least) heap.EnqueueDequeue(c, c.Size);
                    }
                }
            }
        }
        var result = new List<DiskNode>(heap.Count);
        while (heap.TryDequeue(out var node, out _)) result.Add(node);
        result.Reverse();
        return result;
    }
}
