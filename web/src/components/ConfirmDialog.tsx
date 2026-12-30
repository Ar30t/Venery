import { useCallback, useEffect, useRef, useState } from "react";
import { useLocation } from "react-router-dom";
import { useModalA11y } from "./useModalA11y";

type ConfirmRequest = { title: string; body: string; action: string };
type Pending = ConfirmRequest & { resolve: (ok: boolean) => void };

let show: ((pending: Pending) => void) | null = null;

/**
 * Ask before a destructive action; resolves true only when the user confirms.
 * Used instead of window.confirm, which embedded browsers can suppress: it then
 * returns false and the action silently does nothing.
 */
export function confirmDialog(request: ConfirmRequest): Promise<boolean> {
  return new Promise((resolve, reject) => {
    if (show) show({ ...request, resolve });
    else reject(new Error("ConfirmDialogHost is not mounted"));
  });
}

/** Mounted once, in VeneryShell. */
export function ConfirmDialogHost() {
  const [pending, setPending] = useState<Pending | null>(null);
  const current = useRef<Pending | null>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const { pathname } = useLocation();

  const finish = useCallback((ok: boolean) => {
    current.current?.resolve(ok);
    current.current = null;
    setPending(null);
  }, []);
  const cancel = useCallback(() => finish(false), [finish]);

  useEffect(() => {
    show = (next) => {
      current.current?.resolve(false);
      current.current = next;
      setPending(next);
    };
    return () => {
      show = null;
      cancel();
    };
  }, [cancel]);

  // Leaving the page (browser back) cancels the question it asked.
  useEffect(() => cancel, [pathname, cancel]);

  // Focus lands on the first button, Cancel, so a stray Enter is harmless.
  useModalA11y(pending !== null, panelRef, cancel);

  if (!pending) return null;
  return (
    <div className="confirm-backdrop" onClick={cancel}>
      <div
        ref={panelRef}
        className="confirm-dialog"
        role="alertdialog"
        aria-modal="true"
        aria-labelledby="confirm-title"
        aria-describedby="confirm-body"
        tabIndex={-1}
        onClick={(e) => e.stopPropagation()}
      >
        <h2 id="confirm-title">{pending.title}</h2>
        <p id="confirm-body">{pending.body}</p>
        <div className="confirm-dialog__actions">
          <button type="button" className="btn btn-secondary" onClick={cancel}>
            Cancel
          </button>
          <button type="button" className="btn btn-danger" onClick={() => finish(true)}>
            {pending.action}
          </button>
        </div>
      </div>
    </div>
  );
}
