import { html } from "../htm.mjs";

/**
 *
 * @param {{
 *   onExitClick: (() => void),
 *   onNextClick: (() => void) | "none",
 *   children: ReturnType<typeof html>
 * }} param0
 */
export function WalletOpenContainer({ onExitClick, onNextClick, children }) {
  return html`<div class="container">
    <div class="card">
      <div>
        <h1 class="text-center">Initializing</h1>
        ${children}

        <div class="wizard-buttons-container">
          <button class="button" onClick=${onExitClick}>✖ Cancel</button>
          <button
            class="button w-150"
            onClick=${() => {
              if (onNextClick !== "none") {
                onNextClick();
              }
            }}
            disabled=${onNextClick === "none"}
          >
            ${"Next ➡"}
          </button>
        </div>
      </div>
    </div>
  </div>`;
}
