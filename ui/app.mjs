import { html } from "./htm.mjs";
import { useEffect, useState } from "preact/hooks";
import { KexRound, SetupView } from "./views/kexRoundsAndSetup.mjs";
import { MultisigWallet } from "../lib-multisig/MultisigWallet.mjs";
import { get_multisig_blinded_secret_key } from "../lib-multisig/MultisigWallet.funcs.mjs";
import {
  array_to_str,
  encryptWalletAndAddMeta,
  decryptWallet,
  loadWalletsFromLocalStorage,
  removeWalletFromLocalStorage,
  saveWalletToLocalStorage,
  str_to_array,
  parseUnencryptedWallet,
} from "./storage.mjs";
import { ReadyWallet } from "./views/readyWallet.mjs";
import { downloadBuf, pickFile } from "./utils/downloadUploadBuf.mjs";
import Popover from "./popover.mjs";
import { array_to_hex } from "../utils/bytes.mjs";
import { assertNever } from "../utils/assertNever.mjs";
import { h } from "preact";

/** @typedef {import("./storage.mjs").EncryptedWalletWithMeta} EncryptedWalletWithMeta

/**
 * 
 * @param {{
 *  encryptedWallet: EncryptedWalletWithMeta['encryptedData'],
 *  isEncrypted: EncryptedWalletWithMeta['isEncrypted'],  
 *  onExitClick: ()=>void,
 *  onDownloadClick: ()=>void,
 *  onUpdateWallet: (newWalletEncryptedData: EncryptedWalletWithMeta)=>void
 * }} param0 
 */
function CurrentWallet({
  encryptedWallet,
  onExitClick,
  onDownloadClick,
  isEncrypted,
  onUpdateWallet,
}) {
  const [state, setState] = useState(
    /**
     * @type {(
     * {type: "prompt-password", passwordText: string} |
     * {type: "decrypting", passwordText: string} |
     * {type: "decrypted", wallet: MultisigWallet} |
     * {type: "encrypting"} |
     * {type: "error", message: string}
     * )}
     */
    ({
      type: "prompt-password",
      passwordText: "",
    })
  );

  useEffect(() => {
    if (isEncrypted) {
      return;
    }
    try {
      const w = parseUnencryptedWallet({
        encryptedData: encryptedWallet,
        isEncrypted,
      });
      setState({ type: "decrypted", wallet: w });
    } catch (e) {
      setState({
        type: "error",
        message: "Failed to parse unencrypted wallet",
      });
    }
  }, [isEncrypted, encryptedWallet]);

  useEffect(() => {
    if (state.type !== "decrypting") {
      return;
    }
    let cancelled = false;

    decryptWallet(
      {
        encryptedData: encryptedWallet,
      },
      state.passwordText
    )
      .then((w) => {
        if (cancelled) {
          return;
        }
        setState({ type: "decrypted", wallet: w });
      })
      .catch((e) => {
        if (cancelled) {
          return;
        }
        setState({
          type: "error",
          message: "Failed to decrypt wallet: " + e.message,
        });
      });
    return () => {
      cancelled = true;
    };
  }, [state]);

  if (state.type === "error") {
    return html`<div class="error-message">
      ${state.message}

      <div>
        <button class="button" onClick=${onExitClick}>Exit</button>
      </div>
    </div>`;
  } else if (state.type === "prompt-password") {
    return html`<div class="container">
      <input
        type="password"
        placeholder="Enter wallet password"
        value=${state.passwordText}
        onInput=${(/** @type {any} */ e) =>
          setState({
            type: "prompt-password",
            passwordText: e.currentTarget.value,
          })}
      />
      <div>
        <button
          class="button"
          onClick=${() =>
            setState({
              type: "decrypting",
              passwordText: state.passwordText,
            })}
        >
          Decrypt Wallet
        </button>
        <button class="button" onClick=${onExitClick}>Cancel</button>
      </div>
    </div>`;
  } else if (state.type === "decrypting") {
    return html`<div>Decrypting wallet...</div>`;
  } else if (state.type === "encrypting") {
    return html`<div>Encrypting wallet...</div>`;
  } else if (state.type === "decrypted") {
    const wallet = state.wallet;

    const isNotReady =
      wallet._m_threshold === 0 ||
      wallet._m_kex_rounds_complete <
        wallet._m_signers.length - wallet._m_threshold + 1 + 1;

    if (isNotReady) {
      return html`<${KexRound}
        wallet=${wallet}
        onCancelClick=${onExitClick}
        onDownloadClick=${onDownloadClick}
        onNextClick=${
          {
            /**
             * TODO
             * */
          }
        }
      />`;
    } else {
      return html`<${ReadyWallet}
        onExitClick=${onExitClick}
        onDownloadClick=${onDownloadClick}
        wallet=${wallet}
      />`;
    }
  } else {
    return assertNever(state);
  }
}

export function App() {
  const [wallets, setWallets] = useState(() =>
    loadWalletsFromLocalStorage()
      .map((walletInfo) => ({
        encryptedWithMeta: walletInfo,
      }))
      .sort((a, b) =>
        a.encryptedWithMeta.createdAt > b.encryptedWithMeta.createdAt ? 1 : -1
      )
  );

  const [state, setState] = useState(
    /** @type {"main" | "init-wizard"} */ ("main")
  );
  const [currentWalletPublicKey, setCurrentWalletPublicKey] = useState("");

  const onWalletExit = () => {
    setCurrentWalletPublicKey("");
    setState("main");
  };

  const onDownloadClick = () => {
    if (!currentWalletPublicKey) {
      alert("Internal error: No wallet selected");
    }
    const walletInfo = wallets.find(
      (w) => w.encryptedWithMeta.pubSpendKey === currentWalletPublicKey
    );

    if (!walletInfo) {
      alert("Internal error: No wallet info");
      return;
    }

    downloadBuf(
      str_to_array(walletInfo.encryptedWithMeta.encryptedData),
      `${
        walletInfo.encryptedWithMeta.name || "multisig-wallet"
      }-backup.multisigwalletexport`
    );
  };

  const onUploadClick = async () => {
    const file = await pickFile(".multisigwalletexport");
    const buffer = await file.arrayBuffer();

    let wallet;
    let password = "";
    while (true) {
      try {
        wallet = await decryptWallet(
          {
            encryptedData: array_to_str(new Uint8Array(buffer)),
          },
          password
        );
        break;
      } catch (e) {
        console.error("Failed to load wallet from backup:", e);
      }
      const passwordPrompt = prompt("Enter wallet password :", "");
      if (passwordPrompt === null) {
        return;
      }
      password = passwordPrompt;
    }

    if (
      wallets.find(
        (w) =>
          w.encryptedWithMeta.pubSpendKey === array_to_hex(wallet.pubSpendKey)
      )
    ) {
      alert("Error: wallet with such key already exists");
      return;
    }
    const isRamOnly = !confirm("Save wallet to local storage?");
    const createdAt = new Date().toISOString();
    const newEncryptedWithMeta = await encryptWalletAndAddMeta(
      wallet,
      createdAt,
      password
    );
    setWallets((old) => [
      ...old,
      {
        encryptedWithMeta: newEncryptedWithMeta,
      },
    ]);
    if (!isRamOnly) {
      saveWalletToLocalStorage(newEncryptedWithMeta);
    }
  };

  if (currentWalletPublicKey) {
    const walletInfo = wallets.find(
      (w) => w.encryptedWithMeta.pubSpendKey === currentWalletPublicKey
    );
    if (!walletInfo) {
      return html`<div class="error-message">
        Internal error: No wallet info
      </div>`;
    }

    const onWalletUpdate = (
      /** @type {EncryptedWalletWithMeta} */ newEncryptedWithMeta
    ) => {
      /** @type {typeof wallets} */
      const newWallets = wallets.map((w) => {
        if (w.encryptedWithMeta.pubSpendKey === currentWalletPublicKey) {
          return {
            encryptedWithMeta: newEncryptedWithMeta,
          };
        } else {
          return w;
        }
      });
      setWallets(newWallets);

      if (walletInfo.encryptedWithMeta.isRamOnly === false) {
        saveWalletToLocalStorage(newEncryptedWithMeta);
      }
    };

    return h(CurrentWallet, {
      encryptedWallet: walletInfo.encryptedWithMeta.encryptedData,
      onExitClick: onWalletExit,
      onDownloadClick: onDownloadClick,
      onUpdateWallet: onWalletUpdate,
      isEncrypted: walletInfo.encryptedWithMeta.isEncrypted,
    });
  }

  if (state === "main") {
    return html`<div class="container">
      <div class="card">
        <div>
          <h1 class="text-center">Multisig</h1>

          <p class="lead">
            A tool for creating aggregated keys to sign and decrypt messages in
            zero-trust environments, built on MuSig and Monero multisig.
          </p>
          <br />
          ${/* TODO: Add an icon here or image? */ ""}
          ${wallets.map((walletInfo, index) => {
            const info = walletInfo.encryptedWithMeta.isEncrypted
              ? null
              : parseUnencryptedWallet(walletInfo.encryptedWithMeta);

            const walletSmall = !info
              ? ""
              : info._m_threshold === 0
              ? "(not initialized)"
              : info._m_kex_rounds_complete <
                info._m_signers.length - info._m_threshold + 1 + 1
              ? `${info._m_threshold}-of-${
                  info._m_signers.length
                } on kex round ${info._m_kex_rounds_complete + 1}/${
                  info._m_signers.length - info._m_threshold + 1 + 1
                }`
              : `ready ${info._m_threshold}-of-${info._m_signers.length}`;
            const walletSmallClass = !info
              ? ""
              : info._m_threshold > 0 &&
                info._m_kex_rounds_complete >=
                  info._m_signers.length - info._m_threshold + 1 + 1
              ? ""
              : "text-muted";

            const lockSymbol = walletInfo.encryptedWithMeta.isEncrypted
              ? "🔒"
              : "";

            return html`
              <button
                class="button button-wallet"
                onClick=${() => {
                  setCurrentWalletPublicKey(
                    walletInfo.encryptedWithMeta.pubSpendKey
                  );
                }}
              >
                <div class="flex-row-space-between">
                  <div class="flex-column-flex-start">
                    <span
                      >${walletInfo.encryptedWithMeta.name || "(no name)"}
                      ${lockSymbol}</span
                    >
                    <small class=${walletSmallClass}>${walletSmall}</small>
                  </div>
                  <button
                    class="icon-button text-muted"
                    onClick=${(/** @type {MouseEvent} */ e) => {
                      e.stopPropagation();
                      if (
                        confirm(
                          `Are you sure you want to remove wallet '${walletInfo.encryptedWithMeta.name}'?`
                        )
                      ) {
                        if (walletInfo.encryptedWithMeta.isRamOnly === false) {
                          removeWalletFromLocalStorage(
                            walletInfo.encryptedWithMeta
                          );
                        }
                        setWallets((old) =>
                          old.filter((w) => w !== walletInfo)
                        );
                      }
                    }}
                    title="Remove wallet"
                  >
                    🗑
                  </button>
                </div>
              </button>
            `;
          })}

          <div class="starting-buttons-container">
            <button
              class="button"
              onClick=${() => {
                setState("init-wizard");
              }}
            >
              ➕︎ Create new wallet
            </button>

            <button class="button" onClick=${onUploadClick}>
              ↺ Import from backup
            </button>
          </div>
        </div>
      </div>
    </div>`;
  } else if (state === "init-wizard") {
    return html`<${SetupView}
      onBackClick=${() => setState("main")}
      onNextClick="${async (
        /** @type {MultisigWallet} */ newWallet,
        /** @type {boolean} */ isRamOnly,
        /** @type {string} */ encryptionPassword
      ) => {
        if (
          wallets.find(
            (w) =>
              w.encryptedWithMeta.pubSpendKey ===
              array_to_hex(newWallet.pubSpendKey)
          )
        ) {
          alert("Internal error: wallet with such key already exists");
          return;
        }
        setState("main");
        const createdAt = new Date().toISOString();

        const newWalletEncryptedWithMeta = await encryptWalletAndAddMeta(
          newWallet,
          createdAt,
          encryptionPassword
        );

        setWallets((old) => [
          ...old,
          {
            encryptedWithMeta: newWalletEncryptedWithMeta,
            encryptionPassword: encryptionPassword,
          },
        ]);
        setCurrentWalletPublicKey(newWalletEncryptedWithMeta.pubSpendKey);
        if (!isRamOnly) {
          saveWalletToLocalStorage(newWalletEncryptedWithMeta);
        }
      }}"
    />`;
  } else {
    return assertNever(state);
  }
}
