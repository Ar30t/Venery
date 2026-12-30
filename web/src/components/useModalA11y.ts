import { useEffect, type RefObject } from "react";

const FOCUSABLE =
  'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

// Open dialogs, oldest first. Only the last one handles keys, so Escape closes
// the command palette without also closing a dialog underneath it.
const openDialogs: symbol[] = [];
let overflowBeforeLock = "";

/**
 * Modal accessibility contract for a role="dialog" surface:
 *  - Escape closes it.
 *  - Focus moves into the dialog on open (first focusable, else the container).
 *  - Tab is trapped within the dialog (wraps at both ends).
 *  - Focus is restored to the previously-focused element on close.
 *  - Body scroll is locked while open.
 *
 * `onClose` must be stable (wrap in useCallback) so the effect doesn't re-run —
 * and steal focus — on every parent render. The container needs tabIndex={-1}
 * so it can receive focus as the fallback target.
 */
export function useModalA11y(
  active: boolean,
  ref: RefObject<HTMLElement | null>,
  onClose: () => void,
) {
  useEffect(() => {
    if (!active) return;
    const container = ref.current;
    const prevFocus = document.activeElement as HTMLElement | null;
    const id = Symbol();
    if (openDialogs.length === 0) {
      overflowBeforeLock = document.body.style.overflow;
      document.body.style.overflow = "hidden";
    }
    openDialogs.push(id);

    const focusables = () =>
      Array.from(container?.querySelectorAll<HTMLElement>(FOCUSABLE) ?? []);

    (focusables()[0] ?? container)?.focus();

    const onKey = (e: KeyboardEvent) => {
      // defaultPrevented: the dialog on top already handled (and may have closed on) it.
      if (e.defaultPrevented || openDialogs[openDialogs.length - 1] !== id) return;
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key === "Tab") {
        const items = focusables();
        if (items.length === 0) {
          e.preventDefault();
          return;
        }
        const first = items[0];
        const last = items[items.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    document.addEventListener("keydown", onKey);

    return () => {
      document.removeEventListener("keydown", onKey);
      openDialogs.splice(openDialogs.indexOf(id), 1);
      if (openDialogs.length === 0) document.body.style.overflow = overflowBeforeLock;
      prevFocus?.focus?.();
    };
  }, [active, ref, onClose]);
}
