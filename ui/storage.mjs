import { MultisigWallet } from "../lib-multisig/MultisigWallet.mjs";
import { array_to_hex, joinBuffers } from "../utils/bytes.mjs";

const LS_KEY_WALLET_PREFIX = "multisig_wallet_data_";

/** @typedef {{
 *   encryptedData: string,
 *   createdAt: string,
 *   name: string,
 *   isEncrypted: boolean,
 *   isRamOnly: boolean,
 *   pubSpendKey: string,
 * }} EncryptedWalletWithMeta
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
  // await new Promise((r) => setTimeout(r, 2000));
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
  // await new Promise((r) => setTimeout(r, 2000));
  return new Uint8Array(decrypted);
}

/**
 *
 * @param {MultisigWallet} wallet
 * @param {string} createdAt
 * @param {string} encryptionKey
 * @param {boolean} isRamOnly
 */
export async function encryptWalletAndAddMeta(
  wallet,
  createdAt,
  encryptionKey,
  isRamOnly
) {
  const walletDataJson = JSON.stringify(wallet.export());
  /** @type {EncryptedWalletWithMeta} */
  const out = {
    name: wallet.name,
    pubSpendKey: array_to_hex(wallet.pubSpendKey),
    encryptedData: array_to_str(
      encryptionKey.length === 0
        ? str_to_array(walletDataJson)
        : await encrypt(str_to_array(walletDataJson), encryptionKey)
    ),
    createdAt,
    isEncrypted: encryptionKey.length > 0,
    isRamOnly,
  };
  return out;
}

/**
 *
 * @param {EncryptedWalletWithMeta} encryptedWithMeta
 */
export function saveWalletToLocalStorage(encryptedWithMeta) {
  const key = LS_KEY_WALLET_PREFIX + encryptedWithMeta.pubSpendKey;

  localStorage.setItem(key, JSON.stringify(encryptedWithMeta));
}

/**
 * @param {string} dataRaw
 */
export function readWalletMetadataFromLocalstorage(dataRaw) {
  try {
    /** @type {EncryptedWalletWithMeta} */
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
 * @param {Pick<EncryptedWalletWithMeta, "encryptedData">} metadata
 * @param {string} encryptionKey
 */
export async function decryptWallet(metadata, encryptionKey) {
  if (encryptionKey.length === 0) {
    return parseUnencryptedWallet({
      encryptedData: metadata.encryptedData,
      isEncrypted: false,
    });
  }
  const decrypted = await decrypt(
    str_to_array(metadata.encryptedData),
    encryptionKey
  );
  const walletDataJson = array_to_str(decrypted);
  const walletData = JSON.parse(walletDataJson);
  return new MultisigWallet(walletData);
}

/**
 *
 * @param {Pick<EncryptedWalletWithMeta, "encryptedData" | "isEncrypted">} metadata
 */
export function parseUnencryptedWallet(metadata) {
  if (metadata.isEncrypted) {
    throw new Error("Wallet is encrypted");
  }
  const walletDataJson = metadata.encryptedData;
  const walletData = JSON.parse(walletDataJson);
  return new MultisigWallet(walletData);
}

export function loadWalletsFromLocalStorage() {
  /** @type {EncryptedWalletWithMeta[]} */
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
 * @param {EncryptedWalletWithMeta} metadata
 */
export function removeWalletFromLocalStorage(metadata) {
  const key = LS_KEY_WALLET_PREFIX + metadata.pubSpendKey;
  localStorage.removeItem(key);
}
