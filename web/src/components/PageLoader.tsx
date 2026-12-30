// Suspense fallback shown while a lazy route chunk loads. Replaces the previous
// `fallback={null}` (blank flash on slow connections) with a quiet, accessible
// loading affordance.
export default function PageLoader() {
  return (
    <div className="page-loader" role="status" aria-live="polite">
      <span className="page-loader__spinner" aria-hidden="true" />
      <span className="page-loader__label">Loading…</span>
    </div>
  );
}
