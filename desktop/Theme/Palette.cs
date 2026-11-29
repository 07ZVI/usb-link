using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Controls.Shapes;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Styling;
using Avalonia.Themes.Fluent;
using Avalonia.Threading;
using Path = Avalonia.Controls.Shapes.Path;

namespace Suhang.Desktop;

internal static class Palette
{
    public const string FontStack = "Segoe UI Variable Text, Segoe UI, Microsoft JhengHei UI, Microsoft JhengHei, PingFang TC";
    public const string MonoStack = "Cascadia Code, Consolas, SF Mono, Menlo, monospace";

    static readonly (string Key, string Light, string Dark)[] Tokens =
    {
        // Warm espresso and gold: layered frosted cards on a soft warm gradient, crisp hairlines, high-contrast controls.
        ("Window", "#F7F1E4", "#1A1713"),
        ("BgFrom", "#FCF9F2", "#1B1814"), ("BgTo", "#EFE0BE", "#2D2316"),
        ("Card", "#B8FFFFFF", "#13FFF6E6"),
        ("CardHover", "#E0FFFFFF", "#1FFFF6E6"),
        ("HoverTint", "#66FFFFFF", "#14FFF4E0"),
        ("ActiveTint", "#22A8711C", "#28E8B556"),
        ("Line", "#182B2116", "#1AFFF3DC"),
        ("LineStrong", "#2C2B2116", "#2FFFF3DC"),
        ("Transparent", "#00000000", "#00000000"),
        ("Field", "#CCFFFFFF", "#18FFF5E6"),
        ("Control", "#BDFFFFFF", "#1BFFF5E6"),
        ("Stroke", "#182B2116", "#19FFF3DC"),
        ("Ink", "#241C13", "#F5F1EA"),
        ("Muted", "#665845", "#B8AFA1"),
        ("Subtle", "#92836C", "#8C8376"),
        ("Accent", "#A46B15", "#EAB85C"),
        ("AccentSoft", "#F2E2C1", "#3D311E"),
        ("Cyan", "#4E7887", "#9DB7C2"),
        // The second chart series (iPad) beside the gold accent (Mac).
        ("Olive", "#6E9146", "#A6C47F"),
        ("OrbWarm", "#E09A5F", "#E6A56C"),
        ("Ok", "#267847", "#88DBA3"),
        ("OkSoft", "#D6ECD9", "#213628"),
        ("Busy", "#A46B15", "#EAB85C"),
        ("BusySoft", "#F2E2C1", "#3D311E"),
        ("Idle", "#8E7F69", "#8C8376"),
        ("IdleSoft", "#152B2116", "#16FFF3DC"),
        ("Warn", "#99570D", "#F4C66D"),
        ("WarnSoft", "#F7E3BE", "#42331A"),
        ("Error", "#C42B1C", "#FF99A4"),
        ("ErrorSoft", "#FADCD6", "#46261E"),
        // One sky for every page now; the per-page keys stay so pages can still be tinted.
        ("PageHome", "#F7F1E4", "#1F1C17"), ("PageShare", "#F7F1E4", "#1F1C17"), ("PageSecurity", "#F7F1E4", "#1F1C17"),
        ("PageDisk", "#F7F1E4", "#1F1C17"), ("PageDetails", "#F7F1E4", "#1F1C17"),
        ("OrbShare", "#3C8C86", "#5FC2B8"), ("OrbSecurity", "#7A63A8", "#A58BE0"), ("OrbDisk", "#B07A4C", "#D49A63"), ("OrbDetails", "#4C8A5E", "#78C48E"),
        ("OnFill", "#FFFFFF", "#FFFFFF"),
        // System Settings tile fills: the same saturated hue in both themes, always under a white glyph.
        ("TileBlue", "#3478F6", "#3478F6"), ("TileGreen", "#30B94D", "#30B94D"), ("TileOrange", "#F2930D", "#F2930D"),
        ("TilePurple", "#8E5BEA", "#8E5BEA"), ("TileTeal", "#24A79C", "#24A79C"), ("TileGray", "#7C7C82", "#7C7C82"),
        ("PrimaryFill", "#292016", "#F4EFE6"),
        ("PrimaryInk", "#FCF7EE", "#221E18"),
        // Disk space: the treemap ground, outlines and one hue per file category.
        ("Surface", "#FFFFFF", "#28241E"), ("MapBg", "#EFE5CF", "#181612"), ("StrokeStrong", "#282B2116", "#2CFFF3DC"),
        ("AgeNew", "#A8711C", "#E8B556"), ("AgeOld", "#A39C8E", "#55504A"),
        // One family around the gold accent — amber, terracotta, olive, sage, plum, sand — distinct in hue but never
        // cold, so the map reads as part of the gradient window rather than a stock chart.
        ("CatApplication", "#D29B3C", "#D6A24A"), ("CatVideo", "#CC5A47", "#D66A56"), ("CatAudio", "#E08F6A", "#E39A78"),
        ("CatImage", "#93A04E", "#9DAA5C"), ("CatDocument", "#5F927F", "#6FA08E"), ("CatArchive", "#9A6B92", "#A87CA0"),
        ("CatCode", "#4F8C95", "#5F9AA2"), ("CatDiskImage", "#BC6276", "#C67284"), ("CatSystem", "#B5794A", "#BE8556"),
        ("CatOther", "#B7AA90", "#A89C84"),
    };

    // Fluent's own switch keys, restated from the palette: a filled neutral track
    // with a white knob when off and the accent when on, in both themes.
    static readonly (string Key, string Light, string Dark)[] SwitchTokens =
    {
        ("ButtonBackgroundDisabled", "#222B2116", "#16FFF3DC"), ("ButtonBorderBrushDisabled", "#00000000", "#00000000"),
        ("ToggleSwitchFillOff", "#D9CDB6", "#4A443A"), ("ToggleSwitchFillOffPointerOver", "#CDBFA5", "#565046"),
        ("ToggleSwitchFillOffPressed", "#AEAEAE", "#767676"), ("ToggleSwitchFillOffDisabled", "#E6E6E6", "#383838"),
        ("ToggleSwitchStrokeOff", "#D9CDB6", "#4A443A"), ("ToggleSwitchStrokeOffPointerOver", "#CDBFA5", "#565046"),
        ("ToggleSwitchStrokeOffPressed", "#AEAEAE", "#767676"), ("ToggleSwitchStrokeOffDisabled", "#E6E6E6", "#383838"),
        ("ToggleSwitchKnobFillOff", "#FFFFFF", "#F2F2F2"), ("ToggleSwitchKnobFillOffPointerOver", "#FFFFFF", "#FFFFFF"),
        ("ToggleSwitchKnobFillOffPressed", "#F4F4F4", "#E4E4E4"), ("ToggleSwitchKnobFillOffDisabled", "#F7F7F7", "#8A8A8A"),
        ("ToggleSwitchFillOn", "#34A853", "#34C759"), ("ToggleSwitchFillOnPointerOver", "#2F9A4C", "#45D068"),
        ("ToggleSwitchFillOnPressed", "#2A8B44", "#2DB34F"), ("ToggleSwitchFillOnDisabled", "#B7D4C1", "#2D4A42"),
        ("ToggleSwitchStrokeOn", "#34A853", "#34C759"), ("ToggleSwitchStrokeOnPointerOver", "#2F9A4C", "#45D068"),
        ("ToggleSwitchStrokeOnPressed", "#2A8B44", "#2DB34F"), ("ToggleSwitchStrokeOnDisabled", "#B7D4C1", "#2D4A42"),
        ("ToggleSwitchKnobFillOn", "#FFFFFF", "#FFFFFF"), ("ToggleSwitchKnobFillOnPointerOver", "#FFFFFF", "#FFFFFF"),
        ("ToggleSwitchKnobFillOnPressed", "#F4F4F4", "#F4F4F4"), ("ToggleSwitchKnobFillOnDisabled", "#FFFFFF", "#6F8795"),
        // Disclosure rows are flat: no outline, a faint fill only under the pointer.
        ("ExpanderHeaderBackground", "#00000000", "#00000000"), ("ExpanderHeaderBackgroundPointerOver", "#0D000000", "#12FFFFFF"),
        ("ExpanderHeaderBackgroundPressed", "#14000000", "#17FFFFFF"), ("ExpanderHeaderBackgroundDisabled", "#00000000", "#00000000"),
        ("ExpanderHeaderBorderBrush", "#00000000", "#00000000"), ("ExpanderHeaderBorderBrushPointerOver", "#00000000", "#00000000"),
        ("ExpanderHeaderBorderBrushPressed", "#00000000", "#00000000"), ("ExpanderContentBackground", "#00000000", "#00000000"),
        ("ExpanderContentBorderBrush", "#00000000", "#00000000"),
        // Tabs are pills (see ThemeStyles): no selection underline.
        ("TabItemHeaderSelectedPipeFill", "#00000000", "#00000000"),
    };

    public static void Install(IResourceDictionary resources)
    {
        var light = new ResourceDictionary();
        var dark = new ResourceDictionary();
        foreach (var (key, l, d) in Tokens)
        {
            light[key] = new SolidColorBrush(Color.Parse(l));
            dark[key] = new SolidColorBrush(Color.Parse(d));
        }
        foreach (var (key, l, d) in SwitchTokens)
        {
            light[key] = new SolidColorBrush(Color.Parse(l));
            dark[key] = new SolidColorBrush(Color.Parse(d));
        }
        resources.ThemeDictionaries[ThemeVariant.Light] = light;
        resources.ThemeDictionaries[ThemeVariant.Dark] = dark;
        // Fluent controls (toggle switches, focus rings) derive from these.
        foreach (var (key, value) in new[] {
            ("SystemAccentColor", "#C08A2E"), ("SystemAccentColorDark1", "#A8711C"),
            ("SystemAccentColorDark2", "#8A5C16"), ("SystemAccentColorDark3", "#6B4711"),
            ("SystemAccentColorLight1", "#D49E45"), ("SystemAccentColorLight2", "#E8B556"),
            ("SystemAccentColorLight3", "#F2CB80") })
            resources[key] = Color.Parse(value);
    }

    public static T Res<T>(this T control, AvaloniaProperty property, string key) where T : Control
    {
        control.Bind(property, control.GetResourceObservable(key));
        return control;
    }
}

/// Stroked 24×24 line icons, drawn rather than loaded so the renderer stays one file.
