import { useEffect, useMemo, useState } from "preact/hooks";
import { MultisigWallet } from "../../lib-multisig/MultisigWallet.mjs";
import { html } from "../htm.mjs";
import { downloadBuf } from "../utils/downloadUploadBuf.mjs";
import Popover from "../popover.mjs";
import { h } from "preact";
import { splitKexMessages } from "./utils.mjs";
import { array_to_hex } from "../../utils/bytes.mjs";

/**
 * @typedef {{
 *   name: string,
 *   size: number,
 *   data: Uint8Array<ArrayBuffer>,
 *   sha256: Uint8Array<ArrayBuffer>
 * }} FileInfo
 */

/**
 * @typedef {{
 *   header?: string | ReturnType<typeof html>,
 *   subheader?: string| ReturnType<typeof html>,
 *   description?: string| ReturnType<typeof html>,
 * }} UiInfo
 */

/**
 *
 * @param {{
 *   uiInfo: UiInfo,
 *   onExitClick: (() => void),
 *   onNextClick: (() => void) | "disabled" | "done",
 *   children: ReturnType<typeof html>
 * }} param0
 */
export function WizardContainer({
  uiInfo,
  onExitClick,
  onNextClick,
  children,
}) {
  return html`<div class="container">
    <div class="card">
      <div>
        <h1 class="text-center">${uiInfo.header}</h1>
        ${uiInfo.subheader
          ? html`<h2 class="text-center">${uiInfo.subheader}</h2>`
          : null}
        ${uiInfo.description
          ? html`
              <div class="text-center mb-24">
                <small class="info-message">${uiInfo.description}</small>
              </div>
            `
          : null}
        ${children}

        <div class="wizard-buttons-container">
          <button
            class="button"
            onClick=${onExitClick}
            disabled=${onNextClick === "done"}
          >
            ✖ Cancel
          </button>
          <button
            class="button w-150"
            onClick=${() => {
              if (onNextClick === "disabled") {
                return;
              } else if (onNextClick === "done") {
                onExitClick();
              } else {
                onNextClick();
              }
            }}
            disabled=${onNextClick === "disabled"}
          >
            ${onNextClick !== "done" ? "Next ➡" : "Done ✔"}
          </button>
        </div>
      </div>
    </div>
  </div>`;
}

/**
 *
 * @param {{
 *   onExit: () => void,
 *   onSelectFile: (fileInfo: FileInfo) => void,
 *   uiInfo: UiInfo
 * }} param0
 */
export function SigningWizardSelectFile({ onExit, onSelectFile }) {
  const [file, setFile] = useState(/** @type {File | undefined} */ (undefined));

  const [fileBuffer, setFileBuffer] = useState(
    /** @type {Uint8Array<ArrayBuffer> | null} */ (null)
  );
  const [fileHash, setFileHash] = useState(
    /** @type {Uint8Array<ArrayBuffer> | null} */ (null)
  );

  useEffect(() => {
    if (!file) {
      return;
    }
    let cancelled = false;

    (async () => {
      await new Promise((r) => setTimeout(r, 1));
      if (cancelled) {
        return;
      }
      const buffer = await file.arrayBuffer();
      if (cancelled) {
        return;
      }

      const hash = await crypto.subtle.digest("SHA-256", buffer);

      if (cancelled) {
        return;
      }

      /*
      await new Promise((r) => setTimeout(r, 1999));
      if (cancelled) {
        return;
      }
        */

      setFileHash(new Uint8Array(hash));

      setFileBuffer(new Uint8Array(buffer));
    })();

    return () => {
      cancelled = true;
    };
  }, [file]);

  return WizardContainer({
    uiInfo: {
      header: "Signing",
    },
    onExitClick: onExit,
    onNextClick:
      file && fileHash && fileBuffer
        ? () => {
            onSelectFile({
              name: file.name,
              size: file.size,
              data: fileBuffer,
              sha256: fileHash,
            });
          }
        : "disabled",
    children: html`
      <div class=${"form-field "}>
        <label for="fileSize"
          >File to sign:
          ${h(Popover, {
            triggerLabel: html`<span class="info-icon ml-8 mr-8">ℹ︎</span>`,
            children: html`
              <div class="popover-header">Arbitrary data signing</div>
              <div class="popover-body">
                <div class="popover-section">
                  The signature will be a generic Ed25519 signature.
                </div>
                <div class="popover-warning">
                  Malicious actors may try to trick you into signing PGP
                  certificate with malicious sub keys. Make sure you understand
                  what you are signing.
                </div>
              </div>
            `,
          })}
        </label>

        <label for="file" class="file-label"
          >${!file ? "Select file" : file.name}</label
        >
        ${h("input", {
          type: "file",
          id: "file",
          class: "file-input",
          onChange: (e) => {
            const t = /** @type {HTMLInputElement} */ (e.target);
            const file = t.files?.[0];
            setFileHash(null);
            setFileBuffer(null);
            setFile(file);
          },
        })}
      </div>
      ${file
        ? html`
            <div class=${"form-field"}>
              <label for="fileSize">File size: </label>
              <input id="fileSize" type="text" readonly value="${file.size}" />
            </div>
          `
        : null}
      ${file
        ? html`
            <div class=${"form-field"}>
              <label for="fileHash">File sha256 hash: </label>
              <input
                id="fileHash"
                type="text"
                readonly
                value="${fileHash ? array_to_hex(fileHash) : "calculating..."}"
              />
            </div>
          `
        : null}
    `,
  });
}

/**
 *
 * @param {{
 *   onExit: () => void,
 *   onDone: (fullSignatures: Uint8Array<ArrayBuffer>[]) => void,
 *   messages: {data: Uint8Array<ArrayBuffer>, sha256: Uint8Array<ArrayBuffer>}[],
 *   uiInfo: UiInfo,
 *   wallet: MultisigWallet
 * }} param0
 */
export function SigningWizardExchangeFlow({
  onExit,
  onDone,
  messages,
  uiInfo,
  wallet,
}) {
  const [nonce, setNonce] = useState(/** @type {string | null} */ (null));
  const [othersInput, setOthersInput] = useState(/** @type {string} */ (""));
  const [errorMessage, setErrorMessage] = useState("");
  const [partialSig, setPartialSig] = useState(
    /** @type {string | null} */ (null)
  );

  useEffect(() => {
    let cancelled = false;
    setNonce(null);
    setErrorMessage("");
    wallet.signing
      .get_nonces_msg_for_messages(messages.map((m) => m.data))
      .then((nonceMsg) => {
        if (cancelled) {
          return;
        }
        setNonce(nonceMsg);
      })
      .catch((e) => {
        if (cancelled) {
          return;
        }
        setErrorMessage(e instanceof Error ? e.message : "Error");
      });
    return () => {
      cancelled = true;
    };
  }, [messages, wallet]);

  return WizardContainer({
    uiInfo,
    onExitClick: onExit,
    onNextClick: () => {
      const msgs = splitKexMessages(othersInput);

      if (!partialSig) {
        if (msgs.length === 0) {
          setErrorMessage("Please enter partial signatures from other signers");
          return;
        }

        if (nonce && msgs.indexOf(nonce) === -1) {
          msgs.push(nonce);
        }
        if (msgs.length !== wallet._m_threshold) {
          setErrorMessage(
            `Expected ${wallet._m_threshold} nonces (including yours), but got ${msgs.length}.`
          );
          return;
        }

        Promise.resolve()
          .then(() => {
            return wallet.signing.get_partial_signatures(
              messages.map((m) => m.data),
              msgs
            );
          })
          .then((partialSigResolved) => {
            setOthersInput("");
            setErrorMessage("");
            setPartialSig(partialSigResolved);
          })
          .catch((e) => {
            setErrorMessage(e instanceof Error ? e.message : "Error");
          });
      } else {
        if (msgs.length === 0) {
          setErrorMessage("Please enter partial signatures from other signers");
          return;
        }
        if (msgs.indexOf(partialSig) === -1) {
          msgs.push(partialSig);
        }
        if (msgs.length !== wallet._m_threshold) {
          setErrorMessage(
            `Expected ${wallet._m_threshold} signatures (including yours), but got ${msgs.length}.`
          );
          return;
        }

        Promise.resolve()

          .then((hash) => {
            return wallet.signing.combine_partial_signatures_for_multiple_messages(
              messages.map((m) => m.sha256),
              msgs
            );
          })
          .then((fullSignatures) => {
            onDone(fullSignatures);
          })
          .catch((e) => {
            setErrorMessage(e instanceof Error ? e.message : "Error");
          });
      }
    },
    children: !partialSig
      ? html`
          <div class=${"form-field"}>
            <label for="myNonce"
              >Your nonce:
              ${h(Popover, {
                triggerLabel: html`<span class="info-icon ml-8 mr-8">ℹ︎</span>`,
                children: html`
                  <div class="popover-header">Nonces</div>
                  <div class="popover-body">
                    <div class="popover-section">
                      Signing requires random nonces to be generated by each
                      signer. These nonces are combined to produce the final
                      signature.
                    </div>
                  </div>
                `,
              })}
            </label>
            <textarea
              id="myNonce"
              type="text"
              readonly
              value="${nonce ? nonce : "calculating..."}"
            />
          </div>

          <div class=${"form-field " + (!errorMessage ? "" : "error")}>
            <label for="otherNonces"
              >Enter others' nonces (one nonce per line):</label
            >
            ${h("textarea", {
              rows: "15",
              placeholder: "",
              id: "otherNonces",
              value: othersInput,
              onInput: (e) => {
                const t = /** @type {HTMLTextAreaElement} */ (e.target);
                setOthersInput(t.value || "");
                setErrorMessage("");
              },
            })}
            ${errorMessage
              ? html`<div class="error-message">${errorMessage}</div>`
              : null}
          </div>
        `
      : html`
          <div class=${"form-field"}>
            <label for="myPartialSignature"
              >Your partial signature:
              ${h(Popover, {
                triggerLabel: html`<span class="info-icon ml-8 mr-8">ℹ︎</span>`,
                children: html`
                  <div class="popover-header">Partial signature</div>
                  <div class="popover-body">
                    <div class="popover-section">
                      To complete the signing process, you need to collect
                      partial signatures from other signers
                    </div>
                  </div>
                `,
              })}
            </label>
            <textarea
              id="myPartialSignature"
              type="text"
              readonly
              value="${partialSig}"
            />
          </div>

          <div class=${"form-field " + (!errorMessage ? "" : "error")}>
            <label for="otherPartialSignatures"
              >Enter others' partial signatures (one per line):</label
            >
            ${h("textarea", {
              rows: "15",
              placeholder: "",
              id: "otherPartialSignatures",
              value: othersInput,
              onInput: (e) => {
                const t = /** @type {HTMLTextAreaElement} */ (e.target);
                setOthersInput(t.value || "");
                setErrorMessage("");
              },
            })}
            ${errorMessage
              ? html`<div class="error-message">${errorMessage}</div>`
              : null}
          </div>
        `,
  });
}

/**
 *
 * @param {{
 *   onExit: () => void,
 *   fullSignature: Uint8Array<ArrayBuffer>,
 *   signatureFileName: string,
 *   verifyInfo: {text: string, code: string|null},
 *   uiInfo: UiInfo,
 *   downloadButtonText?: string
 * }} param0
 */
export function SigningWizardFinal({
  onExit,
  fullSignature,
  signatureFileName,
  verifyInfo,
  uiInfo,
  downloadButtonText = "💾 Download signature",
}) {
  const [signatureDownloaded, setSignatureDownloaded] = useState(false);

  return WizardContainer({
    uiInfo,
    onExitClick: onExit,
    onNextClick: signatureDownloaded ? "done" : "disabled",
    children: html`
      <div class="form-field">
        <button
          class="button w-full"
          onClick=${() => {
            downloadBuf(fullSignature, `${signatureFileName}`);
            setSignatureDownloaded(true);
          }}
        >
          ${downloadButtonText}
        </button>
      </div>

      <div class="verify-section mb-24">
        <div class="verify-text">${verifyInfo.text}</div>
        ${verifyInfo.code
          ? html`<div class="verify-code">${verifyInfo.code}</div>`
          : null}
      </div>
    `,
  });
}

/**
 *
 * @param {{onExit: () => void, wallet: MultisigWallet, ed25519_public_key_file_name: string}} param0
 */
export function SigningWizard({
  onExit,
  wallet,
  ed25519_public_key_file_name,
}) {
  const [fileInfo, setFileInfo] = useState(
    /** @type {FileInfo | null} */ (null)
  );

  const [finalSignature, setFinalSignature] = useState(
    /** @type {Uint8Array<ArrayBuffer> | null} */ (null)
  );

  if (!fileInfo) {
    return h(SigningWizardSelectFile, {
      onExit: onExit,
      onSelectFile: (fi) => {
        setFileInfo(fi);
      },
      uiInfo: {
        header: "Signing",
      },
    });
  }

  if (!finalSignature) {
    return h(SigningWizardExchangeFlow, {
      onExit: onExit,
      onDone: (fullSigs) => {
        if (fullSigs.length !== 1) {
          throw new Error("Expected exactly one signature");
        }
        setFinalSignature(fullSigs[0]);
      },
      messages: [{ data: fileInfo.data, sha256: fileInfo.sha256 }],
      wallet: wallet,
      uiInfo: {
        header: "Signing",
        subheader: fileInfo.name,
        description: array_to_hex(fileInfo.sha256),
      },
    });
  }

  return h(SigningWizardFinal, {
    onExit: onExit,
    fullSignature: finalSignature,
    signatureFileName: `${fileInfo.name}.ed25519.sig`,
    verifyInfo: {
      text: "You can verify this signature using OpenSSL:",
      code: `openssl pkeyutl -verify -pubin \\
  -inkey '${ed25519_public_key_file_name}' \\
  -rawin -in '${fileInfo.name}' \\
  -sigfile '${fileInfo.name}.ed25519.sig'`,
    },
    uiInfo: {
      header: "Signing",
      subheader: fileInfo.name,
      description: array_to_hex(fileInfo.sha256),
    },
  });
}
