import { GlyphTheme } from "./glyphs";
import { useTheme } from "./theme";

export default function ThemeToggle() {
  const { pref, next, cycle } = useTheme();
  const label = `Theme: ${pref}. Switch to ${next}.`;
  return (
    <button type="button" className="vn-theme-toggle" onClick={cycle} title={label} aria-label={label}>
      <GlyphTheme pref={pref} />
    </button>
  );
}
