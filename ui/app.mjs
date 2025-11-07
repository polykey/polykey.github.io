import { html } from "./htm.mjs";
import { useState } from "preact/hooks";
import { KexRound, SetupView } from "./views/kexRoundsAndSetup.mjs";
import { MultisigWallet } from "../lib-multisig/MultisigWallet.mjs";
import { get_multisig_blinded_secret_key } from "../lib-multisig/MultisigWallet.funcs.mjs";
import {
  array_to_str,
  getWalletMeta,
  loadWalletFromMetadata,
  loadWalletsFromLocalStorage,
  removeWalletFromLocalStorage,
  saveWalletToLocalStorage,
  str_to_array,
} from "./storage.mjs";
import { ReadyWallet } from "./views/readyWallet.mjs";
import { downloadBuf, pickFile } from "./utils/downloadUploadBuf.mjs";
import Popover from "./popover.mjs";
import { array_to_hex } from "../utils/bytes.mjs";
import { assertNever } from "../utils/assertNever.mjs";

export function App() {
  const [wallets, setWallets] = useState(() =>
    loadWalletsFromLocalStorage()
      .map((walletInfo) => ({
        ...walletInfo,
        encryptionPassword: "",
      }))
      .sort((a, b) => (a.createdAt > b.createdAt ? 1 : -1))
  );

  const [state, setState] = useState(
    /** @type {"main" | "init-wizard"} */ ("main")
  );
  const [currentWalletIndex, setCurrentWalletIndex] = useState(-1);

  const onWalletExit = () => {
    setWallets((old) =>
      old.map((w, i) =>
        i === currentWalletIndex
          ? {
              ...w,
              encryptionPassword: "",
            }
          : w
      )
    );
    setCurrentWalletIndex(-1);
    setState("main");
  };

  const onDownloadClick = () => {
    if (currentWalletIndex < 0) {
      alert("Internal error: No wallet selected");
    }
    const walletInfo = wallets[currentWalletIndex];
    if (!walletInfo) {
      alert("Internal error: No wallet info");
    }

    downloadBuf(
      str_to_array(walletInfo.data),
      `${walletInfo.name || "multisig-wallet"}-backup.multisigwalletexport`
    );
  };

  const onUploadClick = async () => {
    const file = await pickFile(".multisigwalletexport");
    const buffer = await file.arrayBuffer();

    let wallet;
    let password = "";
    while (true) {
      try {
        wallet = await loadWalletFromMetadata(
          {
            data: array_to_str(new Uint8Array(buffer)),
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
      wallets.find((w) => w.pubSpendKey === array_to_hex(wallet.pubSpendKey))
    ) {
      alert("Error: wallet with such key already exists");
      return;
    }
    const isRamOnly = !confirm("Save wallet to local storage?");
    const createdAt = new Date().toISOString();
    const newMeta = await getWalletMeta(wallet, createdAt, password);
    setWallets((old) => [
      ...old,
      {
        ...newMeta,
        encryptionPassword: password,
        isRamOnly,
      },
    ]);
    if (!isRamOnly) {
      saveWalletToLocalStorage(wallet, createdAt, password);
    }
  };

  if (currentWalletIndex >= 0) {
    const walletInfo = wallets[currentWalletIndex];
    const isNotReady =
      walletInfo.threshold === 0 ||
      walletInfo.roundsNeeded > walletInfo.roundsCompleted;

    const wallet = loadWalletFromMetadata(
      walletInfo,
      walletInfo.encryptionPassword
    );
    if (isNotReady) {
      return html`<${KexRound}
        wallet=${wallet}
        onCancelClick=${onWalletExit}
        onDownloadClick=${onDownloadClick}
        onNextClick=${(/** @type {MultisigWallet} */ newWallet) => {
          (async () => {
            /** @type {typeof wallets} */
            const newWallets = [];
            for (let i = 0; i < wallets.length; i++) {
              if (i === currentWalletIndex) {
                const newMeta = await getWalletMeta(
                  newWallet,
                  walletInfo.createdAt,
                  walletInfo.encryptionPassword
                );
                newWallets.push({
                  ...newMeta,
                  isRamOnly: walletInfo.isRamOnly,
                  encryptionPassword: walletInfo.encryptionPassword,
                });
              } else {
                newWallets.push(wallets[i]);
              }
            }
            setWallets(newWallets);

            if (walletInfo.isRamOnly === false) {
              await saveWalletToLocalStorage(
                newWallet,
                walletInfo.createdAt,
                walletInfo.encryptionPassword
              );
            }
          })();
        }}
      />`;
    } else {
      return html`<${ReadyWallet}
        onExitClick=${onWalletExit}
        onDownloadClick=${onDownloadClick}
        wallet=${wallet}
      />`;
    }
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
            const walletSmall =
              walletInfo.threshold === 0
                ? "(not initialized)"
                : walletInfo.roundsNeeded > walletInfo.roundsCompleted
                ? `${walletInfo.threshold}-of-${
                    walletInfo.totalSigners
                  } on kex round ${walletInfo.roundsCompleted + 1}/${
                    walletInfo.roundsNeeded
                  }`
                : `ready ${walletInfo.threshold}-of-${walletInfo.totalSigners}`;
            const walletSmallClass =
              walletInfo.threshold > 0 &&
              walletInfo.roundsNeeded <= walletInfo.roundsCompleted
                ? ""
                : "text-muted";

            const lockSymbol = walletInfo.isNonEmptyPassword ? "🔒" : "";

            return html`
              <button
                class="button button-wallet"
                onClick=${() => {
                  if (walletInfo.isNonEmptyPassword) {
                    const password = prompt(
                      `Enter password for wallet '${walletInfo.name}':`
                    );
                    if (password === null) {
                      return;
                    }
                    try {
                      loadWalletFromMetadata(walletInfo, password);
                    } catch (e) {
                      alert("Failed to load wallet with provided password");
                      return;
                    }
                    setWallets((old) =>
                      old.map((w, i) =>
                        i === index ? { ...w, encryptionPassword: password } : w
                      )
                    );
                  }
                  setCurrentWalletIndex(index);
                }}
              >
                <div class="flex-row-space-between">
                  <div class="flex-column-flex-start">
                    <span>${walletInfo.name || "(no name)"} ${lockSymbol}</span>
                    <small class=${walletSmallClass}>${walletSmall}</small>
                  </div>
                  <button
                    class="icon-button text-muted"
                    onClick=${(/** @type {MouseEvent} */ e) => {
                      e.stopPropagation();
                      if (
                        confirm(
                          `Are you sure you want to remove wallet '${walletInfo.name}'?`
                        )
                      ) {
                        if (walletInfo.isRamOnly === false) {
                          removeWalletFromLocalStorage(walletInfo);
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
                if (1 + 1 == 3) {
                  const _demoWallet = new MultisigWallet({
                    name: "Test Wallet",
                    privSpendKey: get_multisig_blinded_secret_key(
                      new Uint8Array([
                        0x69, 0x55, 0xe2, 0x96, 0xf3, 0xd1, 0x1d, 0x73, 0x16,
                        0x13, 0x71, 0x6a, 0x86, 0x6a, 0x7c, 0xb5, 0x69, 0xff,
                        0x4b, 0xad, 0x0, 0x7f, 0xc8, 0x88, 0x54, 0x1a, 0x40,
                        0xe7, 0x32, 0x42, 0x95, 0xa,
                      ])
                    ),
                    privViewKey: get_multisig_blinded_secret_key(
                      new Uint8Array([
                        0x72, 0xa1, 0x2, 0x79, 0x73, 0x5, 0x88, 0x83, 0x7a,
                        0x46, 0x31, 0xae, 0x94, 0x7b, 0x16, 0xc7, 0xca, 0xe6,
                        0x11, 0xff, 0x25, 0xb4, 0x8b, 0x2c, 0x4a, 0x70, 0x28,
                        0x52, 0xbe, 0xf3, 0x91, 0x4,
                      ])
                    ),
                    r_secret_base: new Uint8Array(32).fill(33),
                    // walletNameToPrivViewKey("Test Wallet"),
                  });
                  const createdAt = new Date().toISOString();
                  if (
                    wallets.find(
                      (w) =>
                        w.pubSpendKey === array_to_hex(_demoWallet.pubSpendKey)
                    )
                  ) {
                    alert(
                      "Internal error: wallet with such key already exists"
                    );
                    return;
                  }
                  (async () => {
                    const newMeta = await getWalletMeta(
                      _demoWallet,
                      createdAt,
                      ""
                    );
                    setWallets((old) => [
                      ...old,
                      {
                        ...newMeta,
                        encryptionPassword: "",
                      },
                    ]);
                    saveWalletToLocalStorage(_demoWallet, createdAt, "");
                  })();
                }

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
      onNextClick=${(
        /** @type {MultisigWallet} */ newWallet,
        /** @type {boolean} */ isRamOnly,
        /** @type {string} */ encryptionPassword
      ) => {
        if (
          wallets.find(
            (w) => w.pubSpendKey === array_to_hex(newWallet.pubSpendKey)
          )
        ) {
          alert("Internal error: wallet with such key already exists");
          return;
        }
        setState("main");
        const createdAt = new Date().toISOString();

        getWalletMeta(newWallet, createdAt, encryptionPassword).then(
          (newMeta) => {
            setWallets((old) => [
              ...old,
              {
                ...newMeta,
                encryptionPassword,
                isRamOnly,
              },
            ]);
            setCurrentWalletIndex(wallets.length);
            if (!isRamOnly) {
              saveWalletToLocalStorage(
                newWallet,
                createdAt,
                encryptionPassword
              );
            }
          }
        );
      }}
    />`;
  } else {
    return assertNever(state);
  }
}
