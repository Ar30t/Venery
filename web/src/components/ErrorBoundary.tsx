import { Component, type ErrorInfo, type ReactNode } from "react";

// App-level error boundary. Two failure modes it recovers from:
//  1. A lazy route chunk fails to import — routine in production right after a
//     redeploy when a user's open tab still references the previous build's hashed
//     chunk names, or on a flaky network. React.lazy/Suspense has no error path, so
//     without this the rejected import blanks the whole app.
//  2. Any component throws during render (an unexpected API shape reaching a
//     .map/.length) — which would otherwise unmount the entire tree, shell included.
//
// `resetKey` (the route pathname) clears a per-route crash on navigation, so one
// broken page doesn't wedge the whole session.

const CHUNK_ERROR = /Loading chunk|Loading CSS chunk|dynamically imported module|Importing a module script failed|Failed to fetch/i;

// Guard against a reload loop: only auto-reload for a chunk error if we haven't
// already tried within the last 10s.
const RELOAD_FLAG = "vn:chunk-reload-at";
function tryChunkReload(error: Error): boolean {
  if (!CHUNK_ERROR.test(error.message)) return false;
  try {
    const last = Number(sessionStorage.getItem(RELOAD_FLAG) || 0);
    if (Date.now() - last < 10_000) return false;
    sessionStorage.setItem(RELOAD_FLAG, String(Date.now()));
  } catch {
    // sessionStorage unavailable (private mode) — fall through to manual reload UI.
  }
  window.location.reload();
  return true;
}

type Props = { children: ReactNode; resetKey?: string };
type State = { error: Error | null };

export default class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidUpdate(prev: Props) {
    // Navigated to a new route after a crash — try rendering it.
    if (this.state.error && prev.resetKey !== this.props.resetKey) {
      this.setState({ error: null });
    }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    if (tryChunkReload(error)) return;
    // eslint-disable-next-line no-console
    console.error("ErrorBoundary caught:", error, info.componentStack);
  }

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;

    const isChunk = CHUNK_ERROR.test(error.message);
    return (
      <div className="app-error" role="alert">
        <div className="app-error__card">
          <h1 className="app-error__title">
            {isChunk ? "This page needs a refresh" : "Something went wrong"}
          </h1>
          <p className="app-error__body">
            {isChunk
              ? "The app was updated in the background. Reload to get the latest version."
              : "An unexpected error occurred while rendering this view. The rest of the app is still available."}
          </p>
          <div className="app-error__actions">
            <button
              type="button"
              className="app-error__btn"
              onClick={() => window.location.reload()}
            >
              Reload
            </button>
            <button
              type="button"
              className="app-error__btn app-error__btn--ghost"
              onClick={() => this.setState({ error: null })}
            >
              Try again
            </button>
          </div>
          {import.meta.env.DEV && (
            <pre className="app-error__detail">{error.message}</pre>
          )}
        </div>
      </div>
    );
  }
}
