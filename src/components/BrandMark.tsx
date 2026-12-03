export function BrandMark() {
  return (
    <div className="brand-mark-lockup">
      <span className="brand-symbol" aria-hidden="true">
        <svg viewBox="0 0 36 36" fill="none">
          <circle cx="18" cy="18" r="12.4" />
          <path d="M18 4v8M18 24v8M4 18h8M24 18h8" />
          <circle cx="18" cy="18" r="3.4" />
        </svg>
      </span>
      <span className="brand-copy">
        <strong>SairTrace</strong>
        <span>ANDROID INSPECTOR</span>
      </span>
    </div>
  );
}
