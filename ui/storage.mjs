import { MultisigWallet } from "../lib-multisig/MultisigWallet.mjs";
import { array_to_hex, joinBuffers } from "../utils/bytes.mjs";

const LS_KEY_WALLET_PREFIX = "multisig_wallet_data_";

/** @typedef {{
 *   data: string,
 *   createdAt: string,
 *   name: string,
 *   isNonEmptyPassword: boolean,
 *   isRamOnly: boolean,
 *   threshold: number,
 *   roundsCompleted: number,
 *   roundsNeeded: number,
 *   totalSigners: number,
 *   pubSpendKey: string,
 * }} WalletLocalstorage
 * */

/**
 * PBKDF2(SHA-256) -> AES-GCM 256-bit CryptoKey
 * @param {string} password
 * @returns {Promise<CryptoKey>}
 */
async function deriveAesGcmKey(password) {
  const enc = new TextEncoder();

  const salt = enc.encode("polykey_salt");
  const iterations = 1000;

  const pwKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    { name: "PBKDF2" },
    false,
    ["deriveKey"]
  );

  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt,
      iterations,
    },
    pwKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

/**
 *
 * @param {Uint8Array<ArrayBuffer>} data
 * @param {string} password
 */
async function encrypt(data, password) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesGcmKey(password);

  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data)
  );

  return joinBuffers(iv, ct);
}

/**
 *
 * @param {Uint8Array<ArrayBuffer>} data
 * @param {string} password
 */
async function decrypt(data, password) {
  const key = await deriveAesGcmKey(password);

  const iv = data.slice(0, 12);
  const ct = data.slice(12);

  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    ct
  );
  return new Uint8Array(decrypted);
}

/**
 * @param {Uint8Array<ArrayBuffer>} data
 * @param {string} password
 */
export function encrypt_noop_todo(data, password) {
  // TODO: Use pgp crypto?
  return data;
}
/**
 * @param {Uint8Array<ArrayBuffer>} data
 * @param {string} password
 */
export function decrypt_noop_todo(data, password) {
  return data;
}
/**
 *
 * @param {MultisigWallet} wallet
 * @param {string} createdAt
 * @param {string} encryptionKey
 */
export function getWalletMeta(wallet, createdAt, encryptionKey) {
  const walletDataJson = JSON.stringify(wallet.export());
  return {
    name: wallet.name,
    threshold: wallet._m_threshold,
    roundsCompleted: wallet._m_kex_rounds_complete,
    roundsNeeded: wallet._m_signers.length - wallet._m_threshold + 1 + 1,
    totalSigners: wallet._m_signers.length,
    pubSpendKey: array_to_hex(wallet.pubSpendKey),
    data: array_to_str(
      encrypt_noop_todo(str_to_array(walletDataJson), encryptionKey)
    ),
    createdAt,
    isNonEmptyPassword: encryptionKey.length > 0,
    isRamOnly: false,
  };
}

/**
 *
 * @param {MultisigWallet} wallet
 * @param {string} createdAt
 * @param {string} encryptionKey
 */
export function saveWalletToLocalStorage(wallet, createdAt, encryptionKey) {
  const key = LS_KEY_WALLET_PREFIX + array_to_hex(wallet.pubSpendKey);

  /** @type {WalletLocalstorage} */
  const dataToStore = getWalletMeta(wallet, createdAt, encryptionKey);

  localStorage.setItem(key, JSON.stringify(dataToStore));
}

/**
 * @param {string} dataRaw
 */
export function readWalletMetadataFromLocalstorage(dataRaw) {
  try {
    /** @type {WalletLocalstorage} */
    const data = JSON.parse(dataRaw);
    return data;
  } catch (e) {
    console.error("Failed to parse wallet data from localStorage:", e);
    return null;
  }
}

/**
 *
 * @param {Uint8Array} arr
 */
export function array_to_str(arr) {
  return String.fromCharCode(...arr);
}
/**
 * 
 * @param {string} str 

 */
export function str_to_array(str) {
  const arr = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) {
    arr[i] = str.charCodeAt(i);
  }
  return arr;
}

/**
 *
 * @param {Pick<WalletLocalstorage, "data">} metadata
 * @param {string} encryptionKey
 */
export function loadWalletFromMetadata(metadata, encryptionKey) {
  const decrypted = decrypt_noop_todo(
    str_to_array(metadata.data),
    encryptionKey
  );
  const walletDataJson = array_to_str(decrypted);
  const walletData = JSON.parse(walletDataJson);
  return new MultisigWallet(walletData);
}

export function loadWalletsFromLocalStorage() {
  /** @type {WalletLocalstorage[]} */
  const result = [];
  for (const key in localStorage) {
    if (key.startsWith(LS_KEY_WALLET_PREFIX)) {
      const walletDataRaw = localStorage.getItem(key);
      if (walletDataRaw === null) {
        continue;
      }
      const meta = readWalletMetadataFromLocalstorage(walletDataRaw);
      if (meta === null) {
        continue;
      }
      result.push(meta);
    }
  }
  return result;
}

/**
 *
 * @param {WalletLocalstorage} metadata
 */
export function removeWalletFromLocalStorage(metadata) {
  const key = LS_KEY_WALLET_PREFIX + metadata.pubSpendKey;
  localStorage.removeItem(key);
}
