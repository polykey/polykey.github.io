import { privViewKeyToWalletName } from "../utils.mjs";

/**
 *
 * @param {string} msgsRaw
 * @returns
 */
export function splitKexMessages(msgsRaw) {
  return msgsRaw
    .split(/\n|\s/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

/**
 *
 * @param {Uint8Array<ArrayBuffer>[] | null | undefined} viewKeys
 */
export function getMultisigWalletCreationDate(viewKeys) {
  const HARDCODED_START_TIME_WHEN_UNKNOWN = "2025-11-01T00:00:00.000Z";
  if (viewKeys === null || viewKeys === undefined) {
    return new Date(HARDCODED_START_TIME_WHEN_UNKNOWN);
  }

  const creationDates = viewKeys
    .map((viewKey) => {
      const { created_at } = privViewKeyToWalletName(viewKey);
      return created_at;
    })
    .sort((a, b) => a - b);

  if (creationDates.length === 0) {
    throw new Error("No view keys provided");
  }
  if (creationDates.length === 1) {
    throw new Error(
      "At least two view keys are required to determine creation date"
    );
  }

  if (creationDates.every((timestamp) => timestamp === 0)) {
    return new Date(HARDCODED_START_TIME_WHEN_UNKNOWN);
  }

  if (creationDates.length % 2 === 1) {
    return new Date(creationDates[(creationDates.length - 1) / 2] * 1000);
  } else {
    const mid1 = creationDates[creationDates.length / 2 - 1];
    const mid2 = creationDates[creationDates.length / 2];
    return new Date(((mid1 + mid2) / 2) * 1000);
  }
}
