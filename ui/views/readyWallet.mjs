import { useMemo, useState } from "preact/hooks";
import { MultisigWallet } from "../../lib-multisig/MultisigWallet.mjs";
import { html } from "../htm.mjs";
import { array_to_hex } from "../../utils/bytes.mjs";
import { downloadBuf } from "../utils/downloadUploadBuf.mjs";
import { exportEd25519PublicKey } from "../../utils/ed25519.keys.mjs";
import Popover from "../popover.mjs";
import { privViewKeyToWalletName } from "../utils.mjs";
import { SigningWizard } from "./signing.mjs";
import { h } from "preact";
import {
  PgpDecryptWizard,
  PgpPublicKeyExportWizard,
  PgpTextSigningWizard,
} from "./pgp.mjs";
import { assertNever } from "../../utils/assertNever.mjs";

/**
 *
 * @param {{onExitClick: () => void,onDownloadClick: () => void, wallet: MultisigWallet}} param0
 */
export function ReadyWallet({ onExitClick, onDownloadClick, wallet }) {
  const aggregatedPublicKey = useMemo(
    () => wallet.m_keys.m_account_address.m_spend_public_key,
    [wallet]
  );

  const [state, setState] = useState(
    /** @type {null | "signing" |"signing-pgp-text"| "export-pgp-public-key" | "decrypt-pgp"} */ (
      null
    )
  );

  const ed25519_public_key_file_name = `${
    wallet.name || "multisig-wallet"
  }-ed25519-public-key.pem`;

  if (state === "signing") {
    return h(SigningWizard, {
      onExit: () => {
        setState(null);
      },
      wallet: wallet,
      ed25519_public_key_file_name,
    });
  } else if (state === "signing-pgp-text") {
    return h(PgpTextSigningWizard, {
      onExit: () => {
        setState(null);
      },
      wallet: wallet,
    });
  } else if (state === "export-pgp-public-key") {
    return h(PgpPublicKeyExportWizard, {
      onExit: () => {
        setState(null);
      },
      wallet: wallet,
    });
  } else if (state === "decrypt-pgp") {
    return h(PgpDecryptWizard, {
      onExit: () => {
        setState(null);
      },
      wallet: wallet,
    });
  } else if (state === null) {
    return html`<div class="container">
      <div class="card">
        <div>
          <h1 class="text-center">${wallet.name}</h1>
          <h2 class="text-center">
            ${wallet._m_threshold}-of-${wallet._m_signers.length} multisig
            wallet is ready
          </h2>

          <div class="form-field text-center">
            ${h(Popover, {
              triggerLabel: html`<small class="info-message"
                >${array_to_hex(aggregatedPublicKey)}
              </small>`,
              children: html`
                <div class="popover-header">Multisig Wallet Public Key</div>
                <div class="popover-body">
                  <div class="popover-section">
                    <div class="text-left">
                      <strong>This is the common public key between:</strong>
                      <div class="info-message mb-8 mt-8">
                        ${wallet._m_signers_viewkeys?.map(
                          (vk, idx) =>
                            html`<div>
                              - ${privViewKeyToWalletName(vk).name}
                            </div>`
                        ) || null}
                      </div>
                    </div>
                  </div>
                </div>
              `,
            })}
          </div>

          <div class="form-field">
            <label>Public key</label>
            <div class="readywallet-parts-buttons-container">
              <button
                class="button"
                onClick=${() => {
                  downloadBuf(
                    new TextEncoder().encode(
                      exportEd25519PublicKey(aggregatedPublicKey)
                    ),
                    ed25519_public_key_file_name
                  );
                }}
              >
                Save Ed25519 public key
              </button>

              <button
                class="button"
                onClick=${() => {
                  setState("export-pgp-public-key");
                }}
              >
                Export PGP certificate
              </button>
            </div>
          </div>

          <div class="form-field">
            <label>Signing</label>
            <div class="readywallet-parts-buttons-container">
              <button
                class="button"
                onClick=${() => {
                  setState("signing-pgp-text");
                }}
              >
                Sign PGP message
              </button>

              <button
                class="button"
                onClick=${() => {
                  setState("signing");
                }}
              >
                Sign arbitrary Ed25519 file
              </button>
            </div>
          </div>

          <div class="form-field">
            <label>Decryption</label>
            <div class="readywallet-parts-buttons-container">
              <button
                class="button"
                onClick=${() => {
                  setState("decrypt-pgp");
                }}
              >
                Decrypt PGP message
              </button>
            </div>
          </div>

          <div class="readywallet-bottom-buttons-container">
            <button class="button w-150" onClick=${onDownloadClick}>
              ⤓ Export
            </button>
            <button class="button w-150" onClick=${onExitClick}>✖ Exit</button>
          </div>
        </div>
      </div>
    </div>`;
  } else {
    return assertNever(state);
  }
}
