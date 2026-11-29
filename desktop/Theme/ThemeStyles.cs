using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Presenters;
using Avalonia.Controls.Primitives;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Markup.Xaml.MarkupExtensions;
using Avalonia.Styling;

namespace Suhang.Desktop;

/// App-wide control shapes on top of Fluent: frosted capsule tabs, tactile rounded fields,
/// subtle flyouts and tooltips. Colors stay palette tokens so both themes follow.
internal static class ThemeStyles
{
    public static Styles Build()
    {
        var styles = new Styles();
        Style S(Func<Selector?, Selector> selector, params (AvaloniaProperty Property, object Value)[] setters)
        {
            var style = new Style(selector);
            foreach (var (p, v) in setters) style.Setters.Add(new Setter(p, v is string key ? new DynamicResourceExtension(key) : v));
            styles.Add(style); return style;
        }
        // Tabs: tactile frosted capsule pills with crisp active contrast across Security Center and File Tools.
        S(x => x.OfType<TabControl>(), (TemplatedControl.PaddingProperty, new Thickness(0, 2, 0, 0)));
        S(x => x.OfType<TabItem>(), (TemplatedControl.CornerRadiusProperty, new CornerRadius(Scale.PillRadius)), (TemplatedControl.PaddingProperty, new Thickness(14, 0)),
            (Layoutable.MinHeightProperty, Scale.ControlHeight), (Layoutable.HeightProperty, Scale.ControlHeight), (Layoutable.MarginProperty, new Thickness(0, 0, Scale.Snug, 2)),
            (TemplatedControl.ForegroundProperty, "Muted"), (TemplatedControl.FontSizeProperty, Scale.Body), (TemplatedControl.FontWeightProperty, FontWeight.Medium),
            (TemplatedControl.BackgroundProperty, "Field"), (TemplatedControl.BorderThicknessProperty, new Thickness(1)), (TemplatedControl.BorderBrushProperty, "Stroke"));
        S(x => x.OfType<TabItem>().Template().Is<Control>().Name("PART_SelectedPipe"), (Visual.IsVisibleProperty, false), (Visual.OpacityProperty, 0d));
        S(x => x.OfType<TabItem>().Class(":selected").Template().Is<Control>().Name("PART_SelectedPipe"), (Visual.IsVisibleProperty, false), (Visual.OpacityProperty, 0d));
        S(x => x.OfType<TabItem>().Template().OfType<Border>().Name("PART_LayoutRoot"),
            (Border.CornerRadiusProperty, new CornerRadius(Scale.PillRadius)), (Border.BackgroundProperty, "Field"),
            (Border.BorderThicknessProperty, new Thickness(1)), (Border.BorderBrushProperty, "Stroke"),
            (Decorator.PaddingProperty, new Thickness(14, 0)));
        S(x => x.OfType<TabItem>().Class(":pointerover").Template().OfType<Border>().Name("PART_LayoutRoot"),
            (Border.BackgroundProperty, "CardHover"), (Border.BorderBrushProperty, "LineStrong"));
        S(x => x.OfType<TabItem>().Class(":selected").Template().OfType<Border>().Name("PART_LayoutRoot"),
            (Border.BackgroundProperty, "PrimaryFill"), (Border.BorderBrushProperty, "PrimaryFill"));
        S(x => x.OfType<TabItem>().Class(":selected").Class(":pointerover").Template().OfType<Border>().Name("PART_LayoutRoot"),
            (Border.BackgroundProperty, "PrimaryFill"), (Border.BorderBrushProperty, "PrimaryFill"));
        S(x => x.OfType<TabItem>().Class(":selected"), (TemplatedControl.ForegroundProperty, "PrimaryInk"), (TemplatedControl.FontWeightProperty, FontWeight.SemiBold));
        S(x => x.OfType<TabItem>().Class(":selected").Template().OfType<ContentPresenter>().Name("PART_ContentPresenter"), (ContentPresenter.ForegroundProperty, "PrimaryInk"));
        S(x => x.OfType<TabItem>().Class(":selected").Class(":pointerover").Template().OfType<ContentPresenter>().Name("PART_ContentPresenter"), (ContentPresenter.ForegroundProperty, "PrimaryInk"));

        // Buttons: keep primary/secondary fills intact when disabled instead of Fluent's low-contrast washout.
        S(x => x.OfType<Button>().Class("primary").Class(":disabled").Template().OfType<ContentPresenter>().Name("PART_ContentPresenter"),
            (ContentPresenter.BackgroundProperty, "PrimaryFill"), (ContentPresenter.ForegroundProperty, "PrimaryInk"));
        S(x => x.OfType<Button>().Class("primary-danger").Class(":disabled").Template().OfType<ContentPresenter>().Name("PART_ContentPresenter"),
            (ContentPresenter.BackgroundProperty, "Error"), (ContentPresenter.ForegroundProperty, "PrimaryInk"));
        S(x => x.OfType<Button>().Class("secondary").Class(":disabled").Template().OfType<ContentPresenter>().Name("PART_ContentPresenter"),
            (ContentPresenter.BackgroundProperty, "Control"), (ContentPresenter.BorderBrushProperty, "Stroke"));

        // Fields: tactile rounded inputs with clear boundaries and focus highlight.
        S(x => x.OfType<TextBox>(), (TemplatedControl.CornerRadiusProperty, new CornerRadius(Scale.ControlRadius)), (Layoutable.MinHeightProperty, Scale.ControlHeight),
            (TemplatedControl.PaddingProperty, new Thickness(10, 5)), (TemplatedControl.FontSizeProperty, Scale.Body),
            (TemplatedControl.BackgroundProperty, "Field"), (TemplatedControl.BorderThicknessProperty, new Thickness(1)),
            (TemplatedControl.BorderBrushProperty, "StrokeStrong"));
        S(x => x.OfType<TextBox>().Class(":pointerover"), (TemplatedControl.BorderBrushProperty, "Muted"));
        S(x => x.OfType<TextBox>().Class(":focus"), (TemplatedControl.BorderBrushProperty, "Accent"), (TemplatedControl.BorderThicknessProperty, new Thickness(1.5)));
        S(x => x.OfType<ComboBox>(), (TemplatedControl.CornerRadiusProperty, new CornerRadius(Scale.ControlRadius)), (Layoutable.MinHeightProperty, Scale.ControlHeight),
            (TemplatedControl.PaddingProperty, new Thickness(10, 4)), (TemplatedControl.FontSizeProperty, Scale.Body),
            (TemplatedControl.BackgroundProperty, "Field"), (TemplatedControl.BorderThicknessProperty, new Thickness(1)),
            (TemplatedControl.BorderBrushProperty, "StrokeStrong"));
        S(x => x.OfType<ComboBox>().Class(":pointerover"), (TemplatedControl.BorderBrushProperty, "Muted"));
        S(x => x.OfType<CheckBox>(), (TemplatedControl.FontSizeProperty, Scale.Body));
        S(x => x.OfType<Expander>(), (TemplatedControl.CornerRadiusProperty, new CornerRadius(Scale.ControlRadius + 2)), (TemplatedControl.FontSizeProperty, Scale.Body));
        S(x => x.OfType<ToolTip>(), (TemplatedControl.CornerRadiusProperty, new CornerRadius(Scale.ControlRadius)), (TemplatedControl.FontSizeProperty, Scale.Callout),
            (TemplatedControl.PaddingProperty, new Thickness(Scale.Small, Scale.Snug)));
        S(x => x.OfType<MenuFlyoutPresenter>(), (TemplatedControl.CornerRadiusProperty, new CornerRadius(Scale.ControlRadius + 2)));
        S(x => x.OfType<FlyoutPresenter>(), (TemplatedControl.CornerRadiusProperty, new CornerRadius(Scale.CardRadius)));
        S(x => x.OfType<MenuItem>(), (TemplatedControl.FontSizeProperty, Scale.Body), (Layoutable.MinHeightProperty, 28d));
        return styles;
    }
}
