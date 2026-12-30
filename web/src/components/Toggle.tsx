type ToggleProps = {
  id: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: string;
  hint?: string;
};

export default function Toggle({ id, checked, onChange, label, hint }: ToggleProps) {
  return (
    <div className="toggle-field">
      <label className="toggle-field__label" htmlFor={id}>
        <span>{label}</span>
        {hint && <small className="toggle-field__hint">{hint}</small>}
      </label>
      <button
        id={id}
        type="button"
        role="switch"
        aria-checked={checked}
        className={`toggle ${checked ? "toggle--on" : ""}`}
        onClick={() => onChange(!checked)}
      >
        <span className="toggle__track">
          <span className="toggle__thumb" />
        </span>
      </button>
    </div>
  );
}
