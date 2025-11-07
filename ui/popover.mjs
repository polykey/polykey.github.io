import { useRef, useState, useEffect, useId } from "preact/hooks";
import { html } from "./htm.mjs";

/**
 *
 * @param {{triggerLabel: ReturnType<typeof html>, children: ReturnType<typeof html>}} param0
 * @returns
 */
const Popover = ({ triggerLabel, children }) => {
  const [open, setOpen] = useState(false);
  const triggerRef = useRef(/** @type {HTMLElement | null} */ (null));
  const panelRef = useRef(/** @type {HTMLElement | null} */ (null));
  const id = useId();

  // Close on outside click only
  useEffect(() => {
    if (!open) return;
    const onPointerDown = (/** @type {PointerEvent}*/ e) => {
      const t = /** @type {HTMLElement | null} */ (e.target);
      if (panelRef.current?.contains(t) || triggerRef.current?.contains(t)) return;
      setOpen(false);
    };
    document.addEventListener("pointerdown", onPointerDown, { capture: true });
    return () => document.removeEventListener("pointerdown", onPointerDown, { capture: true });
  }, [open]);

  return html`
    <div class="popover-wrap">
      <button
        class="popover-trigger"
        ref=${triggerRef}
        aria-haspopup="dialog"
        aria-expanded=${open}
        aria-controls=${id}
        onClick=${() => setOpen(true)}
      >
        ${triggerLabel}
      </button>

      ${open &&
      html`
        <div
          id=${id}
          role="dialog"
          class="popover"
          ref=${panelRef}
          onClick=${(/** @type {MouseEvent}*/ e) =>
            // keep open on inside clicks
            e.stopPropagation()}
        >
          ${children}
        </div>
      `}
    </div>
  `;
};

export default Popover;
