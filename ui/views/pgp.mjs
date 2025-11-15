import { useMemo, useState } from "preact/hooks";
import { MultisigWallet } from "../../lib-multisig/MultisigWallet.mjs";
import {
  SigningWizardExchangeFlow,
  SigningWizardFinal,
  WizardContainer,
} from "./signing.mjs";
import { html } from "../htm.mjs";
import Popover from "../popover.mjs";
import { privViewKeyToWalletName } from "../utils.mjs";
import {
  getPublicKeyExport,
  getSubkeyPublicPacketData,
} from "../../lib-pgp/transferrablePublicKey.pack.mjs";
import { h } from "preact";
import { packArmored, parseArmored } from "../../lib-pgp/utils.mjs";
import { ed25519pointToX25519point } from "../../lib-ed25519/x25519.mjs";
import {
  parsePackets,
  parsePublicOrPrivateKeyPacket,
} from "../../lib-pgp/packets.read.mjs";
import {
  decrypt_message_v4,
  find_message_ecdh_pkesk,
  get_literal_data_packet,
  get_message_ecdh_session_key,
  getCleartextSignedMessageV4,
} from "../../lib-pgp/messages.mjs";
import { getMultisigWalletCreationDate, splitKexMessages } from "./utils.mjs";
import { sha256 } from "../../lib-hashes/sha256.mjs";
import { config } from "../config.mjs";
import { array_to_hex } from "../../utils/bytes.mjs";

/**
 * @typedef {{name: string, email: string, endDate: string}} PgpCertificateData
 */

/**
 *
 * @param {{onExit: () => void, wallet: MultisigWallet}} param0
 */
export function PgpPublicKeyExportWizard({ onExit, wallet }) {
  const [certConfig, setCertConfig] = useState(() => {
    const today = new Date();
    today.setUTCHours(0, 0, 0, 0);
    const fiveYearsLater = new Date(today);
    fiveYearsLater.setFullYear(fiveYearsLater.getFullYear() + 5);

    const defaultName =
      wallet._m_signers_viewkeys
        ?.map((viewKey) => privViewKeyToWalletName(viewKey).name)
        .join(", ") || "Multisig Wallet";

    return /** @type {PgpCertificateData} */ ({
      name: defaultName,
      email: "",
      endDate: fiveYearsLater.toISOString(),
    });
  });

  const startDate = config.useZeroStartDate
    ? new Date(0)
    : getMultisigWalletCreationDate(wallet._m_signers_viewkeys);
  const startDateKey = startDate;
  const startDayCertificate = startDate;

  const [jsonError, setJsonError] = useState(
    /** @type {string | null} */ (null)
  );

  const [messagesToSign, setMessagesToSign] = useState(
    /** @type {Uint8Array<ArrayBuffer>[] | null} */ (null)
  );

  const [certData, setCertData] = useState(/** @type {string | null} */ (null));

  const subheader = certConfig.email
    ? `${certConfig.name} <${certConfig.email}>`
    : certConfig.name;
  const description = `${startDayCertificate.toLocaleString()} - ${new Date(
    certConfig.endDate
  ).toLocaleString()}`;

  if (certData) {
    return h(SigningWizardFinal, {
      onExit: onExit,
      fullSignature: new TextEncoder().encode(certData),
      signatureFileName: `${certConfig.name}.asc`,
      verifyInfo: {
        text: "You can share this PGP public key certificate with others",
        code: null,
      },
      uiInfo: {
        header: "PGP Certificate Is Ready",
        subheader,
        description,
      },
      downloadButtonText: "💾 Download PGP Public Key Certificate",
    });
  }

  // TODO: datetime-local accepts local time, but toISOString returns UTC time

  if (messagesToSign) {
    return h(SigningWizardExchangeFlow, {
      onExit: onExit,
      onDone: (fullSigs) => {
        const public_key = new Uint8Array(
          wallet.m_keys.m_account_address.m_spend_public_key
        );
        const { signMessagesData, certBinaryData } = getPublicKeyExport(
          {
            publicKey: public_key,
            x25519publicKey: ed25519pointToX25519point(public_key),
            name: certConfig.name,
            email: certConfig.email,
            startDate: startDateKey,
            endDate: new Date(certConfig.endDate),
            v: 1,
          },
          fullSigs.map((sig) => {
            const r = sig.slice(0, 32);
            const s = sig.slice(32, 64);
            return { r, s };
          })
        );
        if (signMessagesData.length !== messagesToSign?.length) {
          throw new Error("Internal error: signatures count mismatch");
        }
        const armoredCert = packArmored("PUBLIC KEY BLOCK", certBinaryData, {
          Comment: "Created with Monero Multisig Wallet",
        });
        setCertData(armoredCert);
      },
      messages: messagesToSign.map((data) => ({
        data,
        sha256: new Uint8Array(sha256(data.buffer)),
      })),
      wallet: wallet,
      uiInfo: {
        header: "Signing PGP certificate",
        subheader,
        description,
      },
    });
  }

  return WizardContainer({
    uiInfo: {
      header: "Export PGP Public Key",
      subheader: `PGP certificate data`,
    },
    onExitClick: onExit,
    onNextClick: () => {
      const public_key = new Uint8Array(
        wallet.m_keys.m_account_address.m_spend_public_key
      );

      const { signMessagesData } = getPublicKeyExport({
        publicKey: public_key,
        x25519publicKey: ed25519pointToX25519point(public_key),
        name: certConfig.name,
        email: certConfig.email,
        startDate: startDateKey,
        endDate: new Date(certConfig.endDate),
        v: 1,
      });
      setMessagesToSign(signMessagesData);
    },
    children: html`
      <div class=${"form-field "}>
        <label for="pgpName">Name: </label>
        <input
          id="pgpName"
          type="text"
          placeholder=""
          value=${certConfig.name}
          onInput=${(/** @type {any} */ e) => {
            setCertConfig({ ...certConfig, name: e.target.value });
            setJsonError(null);
          }}
        />
      </div>

      <div class=${"form-field "}>
        <label for="pgpEmail">Email: </label>
        <input
          id="pgpEmail"
          type="email"
          placeholder=""
          value=${certConfig.email}
          onInput=${(/** @type {any} */ e) => {
            setCertConfig({ ...certConfig, email: e.target.value });
            setJsonError(null);
          }}
        />
      </div>

      ${config.useZeroStartDate
        ? null
        : html`
            <div class=${"form-field "}>
              <label for="pgpStartDate"
                >Start date:
                ${h(Popover, {
                  triggerLabel: html`<span class="info-icon ml-8 mr-8"
                    >ℹ︎</span
                  >`,
                  children: html`
                    <div class="popover-header">Starting date</div>
                    <div class="popover-body">
                      <div class="popover-section">
                        Each wallet participant provided a date in the round 1
                        message. The median of them is used here.
                      </div>
                      <div class="popover-section">
                        It cannot be changed because PGP decryption certificate
                        data is derived from it.
                      </div>
                    </div>
                  `,
                })}
              </label>
              <input
                id="pgpStartDate"
                type="datetime-local"
                placeholder=""
                value=${startDayCertificate.toISOString().slice(0, 19)}
                readonly
                onInput=${(/** @type {any} */ e) => {
                  //
                }}
              />
            </div>
          `}

      <div class=${"form-field "}>
        <label for="pgpEndDate">End date: </label>
        <input
          id="pgpEndDate"
          type="datetime-local"
          placeholder=""
          value=${certConfig.endDate.slice(0, 19)}
          onInput=${(/** @type {any} */ e) => {
            setCertConfig({ ...certConfig, endDate: e.target.value });
            setJsonError(null);
          }}
        />
      </div>

      <div class=${"form-field " + (!jsonError ? "" : "error")}>
        <label for="jsonCertData"
          >Or enter data as JSON:

          <${Popover}
            triggerLabel=${html`<span class="info-icon ml-8 mr-8">ℹ︎</span>`}
            children=${html`
              <div class="popover-header">Why json?</div>
              <div class="popover-body">
                <div class="popover-section">
                  It is required that all pariticipants in the multisig wallet
                  use the exact same PGP certificate data. To make it easier to
                  share and copy the data without errors, you can use the JSON
                  representation of the data.
                </div>
              </div>
            `}
          />
        </label>
        <textarea
          id="jsonCertData"
          type="text"
          onInput=${(/** @type {any} */ e) => {
            try {
              /** @type {PgpCertificateData} */
              const data = JSON.parse(e.target.value);
              setCertConfig(data);
              setJsonError(null);
            } catch {
              setJsonError("Invalid JSON");
            }
          }}
          value="${JSON.stringify(certConfig)}"
        />
        ${jsonError
          ? html`<div class="error-message">${jsonError}</div>`
          : null}
      </div>
    `,
  });
}

/**
 *
 * @param {{onExit: () => void, wallet: MultisigWallet}} param0
 */
export function PgpDecryptWizard({ onExit, wallet }) {
  const [msgsInput, setMsgsInput] = useState("");

  const [derivedSecrets, setDerivedSecrets] = useState("");

  const [error, setError] = useState(/** @type {string | null} */ (null));

  const [partialDerivedSecret, setPartialDerivedSecret] = useState(
    /** @type {string | null} */ (null)
  );

  const [decryptedMessage, setDecryptedMessage] = useState(
    /** @type {string | null} */ (null)
  );

  if (decryptedMessage) {
    return WizardContainer({
      uiInfo: {
        header: "PGP Message Decrypted",
      },
      onExitClick: onExit,
      onNextClick: "done",
      children: html`<div class="form-field">
        <label for="decryptedMessage">Decrypted Message:</label>
        <textarea id="decryptedMessage" rows="20" readonly>
${decryptedMessage}</textarea
        >
      </div>`,
    });
  }

  if (partialDerivedSecret) {
    return WizardContainer({
      uiInfo: {
        header: "Decrypt PGP message",
        subheader: "Exchange derived secrets",
      },
      onExitClick: onExit,
      onNextClick: async () => {
        try {
          const msgs = splitKexMessages(derivedSecrets);
          if (!msgs.includes(partialDerivedSecret)) {
            msgs.push(partialDerivedSecret);
          }
          const finalDerivedSecret = wallet.x25519.join_derived_secrets(msgs);

          const { data } = parseArmored(msgsInput);
          const messagePackets = parsePackets(data);

          const public_key = new Uint8Array(
            wallet.m_keys.m_account_address.m_spend_public_key
          );
          const x25519publicKey = ed25519pointToX25519point(public_key);

          const created_at_s = config.useZeroStartDate
            ? 0
            : Math.floor(
                getMultisigWalletCreationDate(
                  wallet._m_signers_viewkeys
                ).getTime() / 1000
              );
          const subkeyPacket = getSubkeyPublicPacketData(
            x25519publicKey,
            created_at_s
          );

          const sessionKey = await get_message_ecdh_session_key(
            messagePackets,
            subkeyPacket,
            finalDerivedSecret
          );

          const decryptedPackets = await decrypt_message_v4(
            messagePackets,
            sessionKey.symmetricAlgoName,
            sessionKey.sessionKey
          );
          const literalPacket = await get_literal_data_packet(decryptedPackets);
          const decompressedText = new TextDecoder().decode(literalPacket.data);

          setDecryptedMessage(decompressedText);
          setError(null);
        } catch (e) {
          setError(e instanceof Error ? e.message : "Error");
        }
      },
      children: html`
        <div class=${"form-field"}>
          <label for="myDerivedSecret"
            >Your partical derived secret:
            ${h(Popover, {
              triggerLabel: html`<span class="info-icon ml-8 mr-8">ℹ︎</span>`,
              children: html`
                <div class="popover-header">Derived secret</div>
                <div class="popover-body">
                  <div class="popover-section">
                    This will derive the shared secret needed to decrypt the PGP
                    message. Share this derived secret with other wallet
                    members, and enter their derived secrets below.
                  </div>
                  <div class="popover-warning">
                    Keep this derived secret private. Anyone with these secrets
                    can decrypt the message.
                  </div>
                </div>
              `,
            })}
          </label>
          <textarea
            id="myDerivedSecret"
            type="text"
            readonly
            value="${partialDerivedSecret}"
          />
        </div>

        <div class=${"form-field " + (!error ? "" : "error")}>
          <label for="otherNonces"
            >Enter others' derived secrets (one secret per line):</label
          >
          ${h("textarea", {
            rows: "15",
            placeholder: "",
            id: "otherNonces",
            value: derivedSecrets,
            onInput: (e) => {
              const t = /** @type {HTMLTextAreaElement} */ (e.target);
              setDerivedSecrets(t.value || "");
              setError(null);
            },
          })}
          ${error ? html`<div class="error-message">${error}</div>` : null}
        </div>
      `,
    });
  }

  return WizardContainer({
    uiInfo: {
      header: "Decrypt PGP message",
    },
    onExitClick: onExit,
    onNextClick: () => {
      try {
        const { data } = parseArmored(msgsInput);
        const messagePackets = parsePackets(data);

        const public_key = new Uint8Array(
          wallet.m_keys.m_account_address.m_spend_public_key
        );
        const x25519publicKey = ed25519pointToX25519point(public_key);
        const created_at_s = config.useZeroStartDate
          ? 0
          : Math.floor(
              getMultisigWalletCreationDate(
                wallet._m_signers_viewkeys
              ).getTime() / 1000
            );
        const subkeyPacket = getSubkeyPublicPacketData(
          x25519publicKey,
          created_at_s
        );

        const pkesk = find_message_ecdh_pkesk(messagePackets, subkeyPacket);

        const partialDerivedSecret = wallet.x25519.get_parital_derived_secrets(
          pkesk.ephemeralKeyBuf
        );
        setPartialDerivedSecret(partialDerivedSecret);
        setError(null);
      } catch (e) {
        setError(e instanceof Error ? e.message : "Error");
      }
    },
    children: html` <div class=${"form-field " + (!error ? "" : "error")}>
      <label for="jsonCertData">Enter encrypted PGP message: </label>

      <textarea
        id="jsonCertData"
        type="text"
        onInput=${(/** @type {any} */ e) => {
          setMsgsInput(e.target.value);
          setError(null);
        }}
        value="${msgsInput}"
        rows="20"
      />
      ${error ? html`<div class="error-message">${error}</div>` : null}
    </div>`,
  });
  //
}

/**

 * @param {{onExit: () => void, onMessage: (message: string) => void}} param0
 */
export function PgpTextSigningEnterText({ onExit, onMessage }) {
  const [message, setMessage] = useState("");

  return WizardContainer({
    uiInfo: {
      header: "PGP Text Signing",
    },
    onExitClick: onExit,
    onNextClick: () => {
      onMessage(message);
    },
    children: html` <div class=${"form-field"}>
      <label for="pgpCleartextMessage"
        >Enter text message to sign:
        ${h(Popover, {
          triggerLabel: html`<span class="info-icon ml-8 mr-8">ℹ︎</span>`,
          children: html`
            <div class="popover-header">PGP Cleartext signing</div>
            <div class="popover-body">
              <div class="popover-section">
                This will create a PGP cleartext signed message that can be
                verified by anyone with exported PGP public key certificate.
              </div>
              <div class="popover-highlight">
                Note that message must be exactly the same for all wallet
                participants to create a valid multisig signature.
              </div>
            </div>
          `,
        })}
      </label>

      <textarea
        id="pgpCleartextMessage"
        rows="20"
        onInput=${(/** @type {any} */ e) => {
          setMessage(e.target.value);
        }}
        value="${message}"
      />
    </div>`,
  });
}
/**
 *
 * @param {{onExit: () => void, wallet: MultisigWallet}} param0
 */
export function PgpTextSigningWizard({ onExit, wallet }) {
  const [message, setMessage] = useState("");

  const [finalSignedMessage, setFinalSignedMessage] = useState("");

  const publicKeyTimestamp = useMemo(() => {
    const startDate = config.useZeroStartDate
      ? new Date(0)
      : getMultisigWalletCreationDate(wallet._m_signers_viewkeys);
    return Math.floor(startDate.getTime() / 1000);
  }, [wallet]);
  const publicKey = useMemo(() => {
    return wallet.m_keys.m_account_address.m_spend_public_key;
  }, [wallet]);

  const { hashToSign, hashOfHashToSign } = useMemo(() => {
    const info = getCleartextSignedMessageV4(
      {
        publicKey,
        publicKeyTimestamp,
        signatureCreateTimestamp: publicKeyTimestamp,
      },
      message
    );
    const hashOfHash = new Uint8Array(sha256(info.hashToSign.buffer));

    return { hashToSign: info.hashToSign, hashOfHashToSign: hashOfHash };
  }, [message, wallet, publicKeyTimestamp, publicKey]);

  if (!message) {
    return h(PgpTextSigningEnterText, {
      onExit: onExit,
      onMessage: (msg) => {
        setMessage(msg);
      },
    });
  }

  if (!finalSignedMessage) {
    return h(SigningWizardExchangeFlow, {
      onExit: onExit,
      onDone: (fullSigs) => {
        if (fullSigs.length !== 1) {
          throw new Error("Expected exactly one signature");
        }
        const info = getCleartextSignedMessageV4(
          {
            publicKey,
            publicKeyTimestamp,
            signatureCreateTimestamp: publicKeyTimestamp,
          },
          message,
          fullSigs[0]
        );
        setFinalSignedMessage(info.msgText);
      },
      messages: [{ data: hashToSign, sha256: hashOfHashToSign }],
      wallet: wallet,
      uiInfo: {
        header: "Signing",
        subheader: message.slice(0, 30) + (message.length > 30 ? "..." : ""),
        description: array_to_hex(hashOfHashToSign),
      },
    });
  }

  return WizardContainer({
    uiInfo: {
      header: "PGP Text Signing",
    },
    onExitClick: onExit,
    onNextClick: "done",
    children: html` <div class=${"form-field"}>
      <label for="pgpCleartextMessageSigned"
        >Signed PGP cleartext message:
      </label>

      <textarea
        id="pgpCleartextMessageSigned"
        rows="20"
        onInput=${(/** @type {any} */ e) => {
          setMessage(e.target.value);
        }}
        value="${finalSignedMessage}"
        readonly
      />
    </div>`,
  });
}
