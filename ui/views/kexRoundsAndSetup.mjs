import { useEffect, useMemo, useState } from "preact/hooks";
import { html } from "../htm.mjs";
import { randomKeyUnbiased } from "../../utils/randomKeyUnbiased.mjs";
import { MultisigWallet } from "../../lib-multisig/MultisigWallet.mjs";
import { privViewKeyToWalletName, walletNameToPrivViewKey } from "../utils.mjs";
import { unpackMultisigMessageRound1 } from "../../lib-multisig/MultisigMessage.mjs";
import { are_equal } from "../../lib-multisig/utils.mjs";
import { hex_to_key } from "../../utils/hex_to_key.mjs";
import Popover from "../popover.mjs";
import { splitKexMessages } from "./utils.mjs";
import { h } from "preact";
import { config } from "../config.mjs";

/** @typedef {import("../../lib-ed25519/ed25519.types.js").Key} Key */

/**
 *
 * @param {{ onBackClick: () => void, onNextClick: (wallet: MultisigWallet, isSaveInLocalStorageChecked: boolean, encryptionPassword: string) => void }} param0
 */
export function SetupView({ onBackClick, onNextClick }) {
  const [name, setName] = useState("");

  const GEN_PHASES = 10;
  const AFTER_GEN_DELAY_MS = 500;

  const [keygenPhase, setKeygenPhase] = useState(0);

  const [isGenerateKey, setIsGenerateKey] = useState(true);
  const [manualKey, setManualKey] = useState("");
  const [manualKeyError, setManualKeyError] = useState("");
  const [manualNonceBase, setManualNonceBase] = useState("");
  const [manualNonceBaseError, setManualNonceBaseError] = useState("");

  useEffect(() => {
    if (keygenPhase === 0) {
      return;
    }

    if (keygenPhase < GEN_PHASES) {
      const timeout = setTimeout(() => {
        setKeygenPhase(keygenPhase + 1);
      }, 100);

      return () => clearTimeout(timeout);
    } else {
      const timeout = setTimeout(() => {
        const key = randomKeyUnbiased();
        const nonceBase = randomKeyUnbiased();

        const wallet = new MultisigWallet({
          name: name,
          privViewKey: walletNameToPrivViewKey(
            name,
            new Date().getTime() / 1000
          ),
          privSpendKey: key,
          areKeysFromRegularWallet: false,
          r_secret_base: nonceBase,
        });
        onNextClick(wallet, !isSaveInLocalStorageChecked, encryptionPassword1);
      }, AFTER_GEN_DELAY_MS);

      return () => clearTimeout(timeout);
    }
  }, [keygenPhase]);

  const isNameValid = name.length <= (config.useZeroStartDate ? 31 : 29);

  const [isSaveInLocalStorageChecked, setIsSaveInLocalStorageChecked] =
    useState(true);
  const [encryptionPassword1, setEncryptionPassword1] = useState("");
  const [encryptionPassword2, setEncryptionPassword2] = useState("");
  const [encryptionPasswordError, setEncryptionPasswordError] = useState("");

  const onNextClickInternal = () => {
    let hasPasswordMismatchError = false;
    if (
      (encryptionPassword1 || encryptionPassword2) &&
      encryptionPassword1 !== encryptionPassword2
    ) {
      setEncryptionPasswordError("Passwords do not match");
      hasPasswordMismatchError = true;
    } else {
      setEncryptionPasswordError("");
    }

    if (isGenerateKey) {
      if (hasPasswordMismatchError || !isNameValid) {
        return;
      }
      setKeygenPhase(1);
    } else {
      let key;
      try {
        key = hex_to_key(manualKey);
        setManualKeyError("");
      } catch (error) {
        setManualKeyError("Invalid hex format");
      }

      let nonceBase;
      try {
        nonceBase = hex_to_key(manualNonceBase);
        setManualNonceBaseError("");
      } catch (error) {
        setManualNonceBaseError("Invalid hex format");
      }
      if (!key || !nonceBase || hasPasswordMismatchError || !isNameValid) {
        return;
      }

      const wallet = new MultisigWallet({
        name: name,
        privViewKey: walletNameToPrivViewKey(name, new Date().getTime() / 1000),
        privSpendKey: key,
        areKeysFromRegularWallet: false,
        r_secret_base: nonceBase,
      });
      onNextClick(wallet, !isSaveInLocalStorageChecked, encryptionPassword1);
    }
  };

  return html`<div class="container">
    <div class="card">
      <div>
        <h1 class="text-center">Setup</h1>
        ${keygenPhase === 0
          ? html`
              <div class=${"form-field " + (isNameValid ? "" : "error")}>
                <label for="walletIdentity"
                  >Enter name for this wallet:
                  ${h(Popover, {
                    triggerLabel: html`<span class="info-icon ml-8 mr-8"
                      >ℹ︎</span
                    >`,
                    children: html`
                      <div class="popover-header">Wallet Name</div>
                      <div class="popover-body">
                        <div class="popover-section">
                          This wallet name will be encoded in the round 1 key
                          exchange message as your identity.
                        </div>
                        <div class="popover-section">
                          Choose a name that helps you and others identify this
                          wallet during the multisig setup process.
                        </div>
                        <div class="popover-highlight">
                          <strong>Character limit: </strong>
                          ${config.useZeroStartDate ? 31 : 29} characters
                          maximum
                        </div>
                      </div>
                    `,
                  })}
                </label>
                <input
                  id="walletIdentity"
                  type="text"
                  autocomplete="one-time-code"
                  placeholder=""
                  value=${name}
                  onInput=${(/** @type {any} */ e) => setName(e.target.value)}
                />
                <div class="error-message">
                  Max length is ${config.useZeroStartDate ? 31 : 29} characters
                </div>
              </div>
              <div class="form-field">
                <label class="checkbox">
                  <input
                    type="checkbox"
                    checked=${isSaveInLocalStorageChecked}
                    onChange=${(/** @type {any} */ e) =>
                      setIsSaveInLocalStorageChecked(e.target.checked)}
                  />
                  <span class="checkbox-box"></span>
                  Save in browser storage
                </label>
                ${isSaveInLocalStorageChecked
                  ? null
                  : html` <div class="info-message">
                      You will need to back up the wallet data manually
                    </div>`}
              </div>
              ${isSaveInLocalStorageChecked
                ? html`<div
                    class=${"form-field " +
                    (encryptionPasswordError ? "error" : "")}
                  >
                    <label for="encryptionKey1"
                      >Encryption password (optional):
                      ${h(Popover, {
                        triggerLabel: html`<span class="info-icon ml-8 mr-8"
                          >ℹ︎</span
                        >`,
                        children: html`
                          <div class="popover-header">Encryption Password</div>
                          <div class="popover-body">
                            <div class="popover-section">
                              This password will be used to encrypt your wallet
                              data in browser storage and when you export it.
                            </div>
                            <div class="popover-warning">
                              <span class="popover-warning-icon">⚠</span>
                              If you forget this password, your wallet data
                              cannot be recovered!
                            </div>
                            <div class="popover-highlight">
                              <strong>Optional:</strong> Leave blank for no
                              encryption
                            </div>
                          </div>
                        `,
                      })}
                    </label>
                    <input
                      id="encryptionKey1"
                      type="password"
                      autocomplete="one-time-code"
                      placeholder="Enter encryption password"
                      value=${encryptionPassword1}
                      onInput=${(/** @type {any} */ e) =>
                        setEncryptionPassword1(e.target.value)}
                    />
                    <input
                      id="encryptionKey2"
                      type="password"
                      autocomplete="one-time-code"
                      placeholder="Repeat encryption password"
                      value=${encryptionPassword2}
                      onInput=${(/** @type {any} */ e) =>
                        setEncryptionPassword2(e.target.value)}
                    />
                    ${encryptionPasswordError
                      ? html`<div class="error-message">
                          ${encryptionPasswordError}
                        </div>`
                      : null}
                    <div class="info-message">
                      If provided, this password will be used to encrypt your
                      wallet data in browser storage.
                    </div>
                  </div>`
                : null}

              <div class="form-field">
                <label class="checkbox">
                  <input
                    type="checkbox"
                    checked=${isGenerateKey}
                    onChange=${(/** @type {any} */ e) =>
                      setIsGenerateKey(e.target.checked)}
                  />
                  <span class="checkbox-box"></span>
                  Generate private keys
                </label>
                ${!isGenerateKey
                  ? null
                  : html` <div class="info-message">
                      The keys will be generated
                    </div>`}
              </div>

              ${!isGenerateKey
                ? html`<div
                      class=${"form-field " + (manualKeyError ? "error" : "")}
                    >
                      <label for="privateKey"
                        >Private key:
                        ${h(Popover, {
                          triggerLabel: html`<span class="info-icon ml-8 mr-8"
                            >ℹ︎</span
                          >`,
                          children: html`
                            <div class="popover-header">Private Key</div>
                            <div class="popover-body">
                              <div class="popover-section">
                                This is your main private key for the multisig
                                wallet.
                              </div>
                              <div class="popover-section">
                                Example:
                                <span class="popover-code">a1b2c3d4...</span>
                              </div>
                              <div class="popover-highlight">
                                <strong>Format:</strong> 32 bytes in hexadecimal
                              </div>
                            </div>
                          `,
                        })}
                      </label>
                      <input
                        id="privateKey"
                        type="text"
                        placeholder="Enter private key in hex"
                        value=${manualKey}
                        onInput=${(/** @type {any} */ e) =>
                          setManualKey(e.target.value)}
                      />
                      ${manualKeyError
                        ? html`<div class="error-message">
                            ${manualKeyError}
                          </div>`
                        : null}
                    </div>
                    <div
                      class=${"form-field " +
                      (manualNonceBaseError ? "error" : "")}
                    >
                      <label for="signingNonceBase"
                        >Secret key for signing:
                        ${h(Popover, {
                          triggerLabel: html`<span class="info-icon ml-8 mr-8"
                            >ℹ︎</span
                          >`,
                          children: html`
                            <div class="popover-header">Secret Signing Key</div>
                            <div class="popover-body">
                              <div class="popover-section">
                                This secret key is used to derive nonces for
                                signing multisig messages.
                              </div>
                              <div class="popover-highlight">
                                <strong>Format:</strong> 32 bytes in hexadecimal
                              </div>
                              <div class="popover-warning">
                                <span class="popover-warning-icon">⚠</span>
                                Must be kept private the same way as your
                                private key
                              </div>
                            </div>
                          `,
                        })}
                      </label>
                      <input
                        id="signingNonceBase"
                        type="text"
                        placeholder="Enter secret data for signing in hex"
                        value=${manualNonceBase}
                        onInput=${(/** @type {any} */ e) =>
                          setManualNonceBase(e.target.value)}
                      />
                      ${manualNonceBaseError
                        ? html`<div class="error-message">
                            ${manualNonceBaseError}
                          </div>`
                        : null}
                    </div> `
                : null}
            `
          : keygenPhase < GEN_PHASES
          ? html`<p>Generating key.${".".repeat(keygenPhase)}</p>`
          : html`<p>Key generated!</p>`}

        <div class="wizard-buttons-container">
          <button
            class="button"
            onClick=${onBackClick}
            disabled=${keygenPhase !== 0}
          >
            ✖ Cancel
          </button>
          <button
            class="button w-150"
            onClick=${onNextClickInternal}
            disabled=${keygenPhase !== 0}
          >
            Next ➡
          </button>
        </div>
      </div>
    </div>
  </div>`;
}

/**
 * @typedef {{ wallet: MultisigWallet, onCancelClick: () => void,onDownloadClick: () => void, onNextClick: (wallet: MultisigWallet) => void }} KexRoundProps
 */
/**
 *
 * @param {KexRoundProps} param0
 */
export function KexRound({
  onCancelClick,
  onDownloadClick,
  onNextClick,
  wallet,
}) {
  if (wallet._m_threshold === 0) {
    return html`<${KexRound1}
      wallet="${wallet}"
      onCancelClick="${onCancelClick}"
      onDownloadClick="${onDownloadClick}"
      onNextClick="${onNextClick}"
    />`;
  }

  const status = wallet.get_multisig_status();
  if (status.is_ready) {
    throw new Error("Wallet is already ready");
  }

  const myRoundNKexMessage = useMemo(
    () => wallet.get_next_kex_round_msg(),
    [wallet]
  );

  const [msgsRaw, setMsgsRaw] = useState(``);

  const [errorMessage, setErrorMessage] = useState("");

  const onNextClickInternal = () => {
    try {
      const newWallet = new MultisigWallet(wallet.export());
      newWallet.exchange_multisig_keys(splitKexMessages(msgsRaw));
      onNextClick(newWallet);
      setMsgsRaw("");
    } catch (e) {
      setErrorMessage(
        typeof e === "object" && e && "message" in e
          ? `${e.message}`
          : "Error parsing messages"
      );
    }
  };

  const currentRound = wallet._m_kex_rounds_complete + 1;
  const roundsTotal = wallet._m_signers.length - wallet._m_threshold + 1 + 1;

  return html`<div class="container">
    <div class="card">
      <div>
        <h1 class="text-center">Round ${currentRound} from ${roundsTotal}</h1>

        <div class=${"form-field"}>
          ${/** TODO: Add hint popup */ ""}
          <label for="myRoundNmsg"
            >Your round ${currentRound} message:
            ${h(Popover, {
              triggerLabel: html`<span class="info-icon ml-8 mr-8">ℹ︎</span>`,
              children: html`
                ${currentRound <= roundsTotal - 2
                  ? html`
                      <div class="popover-header">Diffie-Hellman exchange</div>
                      <div class="popover-body">
                        <div class="popover-section">
                          At this phase every sub-set of ${" "}

                          <span class="popover-code">
                            ${wallet._m_signers.length -
                            wallet._m_threshold +
                            1}
                          </span>
                          ${" "} signers need to obtain their own sub-set shared
                          secret.
                        </div>

                        <div class="popover-section">
                          Sub-set size is calculated as (signers_amount -
                          threshold + 1).
                        </div>

                        <div class="popover-highlight">
                          Multi-party Diffie–Hellman key exchange is used to
                          derive shared secrets between sub-sets of signers.
                        </div>
                      </div>
                    `
                  : currentRound == roundsTotal - 1
                  ? html`
                      <div class="popover-header">Pre-final round</div>
                      <div class="popover-body">
                        <div class="popover-section">
                          Each sub-set of signers claim their public key of
                          their shared secret.
                        </div>

                        <div class="popover-section">
                          Sub-set size is calculated as (signers_amount -
                          threshold + 1).
                        </div>

                        <div class="popover-highlight">
                          After this round everyone will be able to construct
                          the final public key.
                        </div>
                      </div>
                    `
                  : html`
                      <div class="popover-header">Final round</div>
                      <div class="popover-body">
                        <div class="popover-section">
                          Verification round. This round is not nessesary to
                          complete the wallet setup, but it is implemented in
                          Monero multisig protocol for safety.
                        </div>

                        <div class="popover-highlight">
                          Messages from all participants for this round contains
                          the same data: common public key.
                        </div>
                      </div>
                    `}
              `,
            })}
          </label>
          <textarea
            id="myRoundNmsg"
            type="text"
            readonly
            value="${myRoundNKexMessage}"
          />
        </div>

        <div class=${"form-field " + (!errorMessage ? "" : "error")}>
          <label for="othersRoundNkeys"
            >Enter others' round ${currentRound} keys (one key per line):
            ${h(Popover, {
              triggerLabel: html`<span class="info-icon ml-8 mr-8">ℹ︎</span>`,
              children: html`
                <div class="popover-header">Key exchange messages</div>
                <div class="popover-body">
                  <div class="popover-section">
                    Data from all other participants is combined.
                  </div>

                  <div class="popover-section">
                    Clicking "next" will do the same as doing
                    <span class="popover-code"
                      >exchange_multisig_keys msg1 msg2 ... msgN</span
                    >
                    in the Monero Wallet CLI.
                  </div>
                </div>
              `,
            })}
          </label>
          <textarea
            rows="10"
            placeholder=""
            id="othersRoundNkeys"
            value=${msgsRaw}
            onInput=${(/** @type {any} */ e) => {
              setMsgsRaw(e.target.value);
              setErrorMessage("");
            }}
          />
          ${errorMessage
            ? html`<div class="error-message">${errorMessage}</div>`
            : null}
        </div>

        <div class="wizard-buttons-container">
          <button class="button" onClick=${onCancelClick}>✖ Cancel</button>
          <button class="button" onClick=${onDownloadClick}>⤓ Export</button>
          <button
            class="button w-150"
            onClick=${onNextClickInternal}
            disabled=${!!errorMessage}
          >
            Next ➡
          </button>
        </div>
      </div>
    </div>
  </div>`;
}

/**
 *
 * @param {KexRoundProps} param0
 */
export function KexRound1({
  onCancelClick,
  onDownloadClick,
  onNextClick,
  wallet,
}) {
  if (wallet._m_threshold !== 0) {
    throw new Error("Wallet is not in round 1");
  }

  const myRound1KexMessage = useMemo(() => wallet.prepare_multisig(), [wallet]);

  const [msgsRaw, setMsgsRaw] = useState("");

  const [errorMessage, setErrorMessage] = useState("");

  const [membersLength, errorMessageFast, infoMessage] = useMemo(() => {
    try {
      const msgsParsed = splitKexMessages(msgsRaw).map((msg) =>
        unpackMultisigMessageRound1(msg)
      );

      const pubKeys = msgsParsed.map((msg) => msg.m_signing_pubkey);
      const uniqPubKeys = pubKeys.filter(
        (key, index, self) => index === self.findIndex((k) => are_equal(k, key))
      );
      if (uniqPubKeys.length !== pubKeys.length) {
        throw new Error("Duplicate signers detected");
      }

      const isMeIncluded = msgsParsed.some((msg) =>
        are_equal(msg.m_signing_pubkey, wallet.pubSpendKey)
      );

      const memberNames = msgsParsed.map((msg) => {
        const isMe = are_equal(msg.m_signing_pubkey, wallet.pubSpendKey);
        const name = privViewKeyToWalletName(msg.privViewKey).name;
        return isMe ? `${name} (You)` : name;
      });

      return [
        isMeIncluded ? memberNames.length : memberNames.length + 1,
        null,
        memberNames.join(", "),
      ];
    } catch (e) {
      return [
        0,
        typeof e === "object" && e && "message" in e
          ? e.message
          : "Error parsing messages",
        null,
      ];
    }
  }, [msgsRaw]);

  const [threshold, setThreshold] = useState(2);
  useEffect(() => {
    if (threshold > membersLength) {
      setThreshold(membersLength);
    }
    if (membersLength > 1 && threshold < 1) {
      setThreshold(1);
    }
  }, [membersLength, threshold]);

  const onNextClickInternal = () => {
    if (errorMessageFast) {
      return;
    }
    if (threshold < 1 || threshold > membersLength) {
      return;
    }
    if (membersLength < 2) {
      return;
    }

    try {
      const newWallet = new MultisigWallet(wallet.export());
      newWallet.make_multisig(threshold, splitKexMessages(msgsRaw));
      onNextClick(newWallet);
    } catch (e) {
      setErrorMessage(
        typeof e === "object" && e && "message" in e
          ? `${e.message}`
          : "Error parsing messages"
      );
    }
  };

  return html`<div class="container">
    <div class="card">
      <div>
        <h1 class="text-center">Round 1</h1>

        <div class=${"form-field"}>
          <label for="myRound1msg"
            >Your round 1 message
            ${h(Popover, {
              triggerLabel: html`<span class="info-icon ml-8 mr-8">ℹ︎</span>`,
              children: html`
                <div class="popover-header">Round 1 message</div>
                <div class="popover-body">
                  <div class="popover-section">
                    This message contains two keys: your main public key and
                    private view key which we use as username. Private view key
                    is not used for anything here except identification.
                  </div>
                  <div class="popover-section">
                    Your main private key is never included into any messages
                    and always stays secret.
                  </div>
                  <div class="popover-section">
                    The message is also signed with your private key. Because
                    signature involves random data, the message will be slightly
                    different each time, but the actual content contains the
                    same.
                  </div>
                  <div class="popover-highlight">
                    This message is the same as the one you get from
                    <span class="popover-code">prepare_multisig</span> command
                    in the Monero Wallet CLI.
                  </div>
                </div>
              `,
            })}
          </label>
          <textarea
            id="myRound1msg"
            type="text"
            readonly
            value="${myRound1KexMessage}"
          />
        </div>

        <div
          class=${"form-field " +
          (!errorMessageFast && !errorMessage ? "" : "error")}
        >
          <label for="othersRound1keys"
            >Enter others' round 1 keys (one key per line):
            ${h(Popover, {
              triggerLabel: html`<span class="info-icon ml-8 mr-8">ℹ︎</span>`,
              children: html`
                <div class="popover-header">Round 1 messages</div>
                <div class="popover-body">
                  <div class="popover-section">
                    There will be several rounds of key exchange messages
                  </div>
                  <div class="popover-highlight">
                    Clicking "next" will do the same as doing${" "}
                    <span class="popover-code"
                      >make_multisig ${threshold} msg1 msg2 ... msgN</span
                    >${" "} command in the Monero Wallet CLI.
                  </div>
                </div>
              `,
            })}
          </label>
          <textarea
            rows="10"
            placeholder=""
            id="othersRound1keys"
            value=${msgsRaw}
            onInput=${(/** @type {any} */ e) => {
              setMsgsRaw(e.target.value);
              setErrorMessage("");
            }}
          />
          ${errorMessageFast
            ? html`<div class="error-message">${errorMessageFast}</div>`
            : errorMessage
            ? html`<div class="error-message">${errorMessage}</div>`
            : infoMessage
            ? html`<div class="info-message">${infoMessage}</div>`
            : null}
        </div>

        <div class=${"form-field"}>
          <label for="myRound1msg"
            >Choose threshold:
            ${h(Popover, {
              triggerLabel: html`<span class="info-icon ml-8 mr-8">ℹ︎</span>`,
              children: html`
                <div class="popover-header">Threshold</div>
                <div class="popover-body">
                  <div class="popover-section">
                    This controls how many members are required to sign or
                    decrypt something.
                  </div>
                  <div class="popover-section">
                    This value must be the same for all members of the multisig
                    wallet, otherwise the wallet setup will fail.
                  </div>
                  <div class="popover-highlight">
                    A threshold of T in a wallet with N members requires (N - T
                    + 2) key exchange rounds to complete the setup.
                  </div>
                </div>
              `,
            })}
          </label>
          <div class="segmented" role="radiogroup" aria-labelledby="mode-label">
            ${membersLength >= 2
              ? new Array(membersLength).fill(0).map((_, i) => {
                  return html`
                    <input
                      type="radio"
                      name="mode"
                      id="threshold-${i}"
                      value=${i + 1}
                      checked=${i + 1 === threshold}
                      onInput=${() => setThreshold(i + 1)}
                    />
                    <label for="threshold-${i}"
                      >${i + 1}-of-${membersLength}</label
                    >
                  `;
                })
              : html`
                  <input
                    type="radio"
                    name="mode"
                    id="threshold-none"
                    value=""
                    checked="false"
                    disabled
                  />
                  <label for="threshold-none">(enter round 1 keys first)</label>
                `}
          </div>
          ${membersLength >= 2 && !errorMessageFast && !errorMessage
            ? html`<div class="info-message">
                This will require ${membersLength - threshold + 1 + 1} key
                exchange rounds
              </div>`
            : null}
        </div>

        <div class="wizard-buttons-container">
          <button class="button" onClick=${onCancelClick}>✖ Cancel</button>
          <button class="button" onClick=${onDownloadClick}>⤓ Export</button>
          <button
            class="button w-150"
            onClick=${onNextClickInternal}
            disabled=${!!errorMessageFast}
          >
            Next ➡
          </button>
        </div>
      </div>
    </div>
  </div>`;
}
