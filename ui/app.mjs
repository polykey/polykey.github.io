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
 *  onExitClick: ()=>void,
 *  onDownloadClick: ()=>void,
 *  onUpdateWallet: (newWalletEncryptedData: EncryptedWalletWithMeta)=>void
 * }} param0 
 */
function CurrentWallet({
  encryptedWallet,
  onExitClick,
  onDownloadClick,
  onUpdateWallet,
}) {
  // TODO: Ask for password if wallet is encrypted and password not provided

  const [wallet, setWallet] = useState(
    /** @type {MultisigWallet | null} */
    (null)
  );
  const [error, setError] = useState("");

  const encryptionPassword = "";
  useEffect(() => {
    let cancelled = false;
    try {
      decryptWallet(
        {
          encryptedData: encryptedWallet,
        },
        encryptionPassword
      ).then((w) => {
        if (cancelled) {
          return;
        }
        setWallet(w);
        setError("");
      });
    } catch (e) {
      setError("Failed to decrypt wallet with provided password");
      setWallet(null);
    }
    return () => {
      cancelled = true;
    };
  }, [encryptedWallet, encryptionPassword]);

  if (error) {
    return html`<div class="error-message">${error}</div>`;
  }
  if (!wallet) {
    return html`<div>Loading wallet...</div>`;
  }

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
  // asdasd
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
