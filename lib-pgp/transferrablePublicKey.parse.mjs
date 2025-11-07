import { addPacketHeader, packPublicKeyPacket } from "./packets.pack.mjs";
import { parsePackets } from "./packets.read.mjs";
import { getSignatureHashingData, verifySignature } from "./signatures.mjs";
import { getHash } from "./utils.mjs";

/**
 *
 * @param {Uint8Array<ArrayBuffer>} packetsBuf
 */
export function parseTransferablePublicKey(packetsBuf) {
  const originalPackets = parsePackets(packetsBuf);
  const packetsShifting = [...originalPackets];

  let version = /** @type {3|4|6|null} */ (null);
  for (const packet of packetsShifting) {
    if (packet.parsedPacket.type === "marker") {
      // skip
      continue;
    }
    if (packet.parsedPacket.type === "user id") {
      // skip
      continue;
    }
    if (
      packet.parsedPacket.type !== "public key" &&
      packet.parsedPacket.type !== "secret key" &&
      packet.parsedPacket.type !== "signature"
    ) {
      throw new Error(
        "Unexpected packet type in transferable public key: " + packet.parsedPacket.type,
      );
    }

    if (version === null) {
      version = packet.parsedPacket.version;
    } else if (version !== packet.parsedPacket.version) {
      throw new Error("Inconsistent public key versions in transferable public key");
    }
  }
  if (version === null) {
    throw new Error("No public key packet found in transferable public key");
  }

  const primaryKeyPacket = packetsShifting.shift();
  if (!primaryKeyPacket) {
    throw new Error("No packets in transferable public key");
  }
  if (
    primaryKeyPacket.parsedPacket.type !== "public key" &&
    primaryKeyPacket.parsedPacket.type !== "secret key"
  ) {
    throw new Error("First packet in transferable public key is not a public key packet");
  }

  const primaryKeyPacketRepacked =
    version === 6
      ? primaryKeyPacket.packetData
      : primaryKeyPacket.parsedPacket.pubkeyAlgoName === "EdDSALegacy"
      ? packPublicKeyPacket({
          type: "public key",
          isSubKey: primaryKeyPacket.parsedPacket.isSubKey,
          pubkey: primaryKeyPacket.parsedPacket.pubkey,
          pubkeyAlgoName: primaryKeyPacket.parsedPacket.pubkeyAlgoName,
          version: primaryKeyPacket.parsedPacket.version,
          timestamp: primaryKeyPacket.parsedPacket.timestamp,
          oidName: primaryKeyPacket.parsedPacket.oidName,
        })
      : null;

  if (!primaryKeyPacketRepacked) {
    throw new Error("Not implemented private key repacking for non-EdDSALegacy due to types");
  }

  if (version === 4) {
    // https://www.rfc-editor.org/rfc/rfc9580.html#name-openpgp-version-4-certifica
    //
    // Primary Key
    //    [Revocation Signature]
    //    [Direct Key Signature...]
    //    [User ID or User Attribute [Signature...]]...
    //    [Subkey [Subkey Revocation Signature...]
    //            Subkey Binding Signature...]...
    //
    // TODO: Read as grammar above
    const userId = packetsShifting.shift();
    if (!userId || userId.parsedPacket.type !== "user id") {
      throw new Error("No user id packet found in transferable public key");
    }
    const userIdSignature = packetsShifting.shift();
    if (!userIdSignature || userIdSignature.parsedPacket.type !== "signature") {
      throw new Error("No user id signature packet found in transferable public key");
    }

    // Verify signature?
    {
      //  https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.3.6
      const signature = userIdSignature.parsedPacket;

      const hashInput = getSignatureHashingData({
        salt: signature.salt,
        version: signature.version,
        sigTypeName: signature.sigTypeName,
        data: [primaryKeyPacketRepacked, userId.packetData],
        pubkeyAlgoName: signature.pubkeyAlgoName,
        hashAlgoName: signature.hashAlgoName,
        sigHashedSubpackets: signature.hashedSubpackets,
      });
      const hash = getHash(signature.hashAlgoName, hashInput);

      if (
        hash[0] !== signature.lastTwoBytesOfHash[0] ||
        hash[1] !== signature.lastTwoBytesOfHash[1]
      ) {
        throw new Error("Main key user-id hash does not match expected 2 bytes");
      }

      verifySignature(signature, primaryKeyPacketRepacked, hash);
    }

    const subkeyPacket = packetsShifting.shift();
    if (
      !subkeyPacket ||
      (subkeyPacket.parsedPacket.type !== "public key" &&
        subkeyPacket.parsedPacket.type !== "secret key")
    ) {
      throw new Error(
        "No subkey packet found in transferable public key, found: " +
          subkeyPacket?.packetTypeName +
          " " +
          subkeyPacket?.parsedPacket?.type,
      );
    }
    const subkeySignaturePacket = packetsShifting.shift();
    if (!subkeySignaturePacket || subkeySignaturePacket.parsedPacket.type !== "signature") {
      throw new Error("No subkey signature packet found in transferable public key");
    }
    {
      const subkeyRepacked =
        subkeyPacket.parsedPacket.pubkeyAlgoName === "ECDH"
          ? packPublicKeyPacket({
              type: "public key",
              isSubKey: subkeyPacket.parsedPacket.isSubKey,
              pubkey: subkeyPacket.parsedPacket.pubkey,
              pubkeyAlgoName: subkeyPacket.parsedPacket.pubkeyAlgoName,
              version: subkeyPacket.parsedPacket.version,
              timestamp: subkeyPacket.parsedPacket.timestamp,
              oidName: subkeyPacket.parsedPacket.oidName,
              kdfParams: subkeyPacket.parsedPacket.kdfParams,
            })
          : null;
      if (!subkeyRepacked) {
        throw new Error("Subkey packet repacking is not implented for non-ECDH due to types");
      }

      const signature = subkeySignaturePacket.parsedPacket;
      const hashInput = getSignatureHashingData({
        salt: signature.salt,
        version: signature.version,
        sigTypeName: signature.sigTypeName,
        data: [primaryKeyPacketRepacked, subkeyRepacked],
        pubkeyAlgoName: signature.pubkeyAlgoName,
        hashAlgoName: signature.hashAlgoName,
        sigHashedSubpackets: signature.hashedSubpackets,
      });
      const hash = getHash(signature.hashAlgoName, hashInput);

      if (
        hash[0] !== signature.lastTwoBytesOfHash[0] ||
        hash[1] !== signature.lastTwoBytesOfHash[1]
      ) {
        throw new Error("Subkey hash does not match expected 2 bytes");
      }

      verifySignature(signature, primaryKeyPacketRepacked, hash);
      /*
      dir({
        name: "Version 4 subkey signature verification data",
        sigTypeName: signature.sigTypeName,
        hash,
        hashInput,
        expectedLast: signature.lastTwoBytesOfHash,
      });
      */
    }

    if (packetsShifting.length !== 0) {
      throw new Error("Extra packets found in transferable public key");
    }
  } else if (version === 6) {
    const signaturePacket = packetsShifting.shift();
    if (!signaturePacket || signaturePacket.parsedPacket.type !== "signature") {
      throw new Error("No signature packet found in transferable public key");
    }
    {
      const signature = signaturePacket.parsedPacket;
      const hashInput = getSignatureHashingData({
        salt: signature.salt,
        version: signature.version,
        sigTypeName: signature.sigTypeName,
        data: [primaryKeyPacket.packetData],
        pubkeyAlgoName: signature.pubkeyAlgoName,
        hashAlgoName: signature.hashAlgoName,
        sigHashedSubpackets: signature.hashedSubpackets,
      });
      const hash = getHash(signature.hashAlgoName, hashInput);

      if (
        hash[0] !== signature.lastTwoBytesOfHash[0] ||
        hash[1] !== signature.lastTwoBytesOfHash[1]
      ) {
        throw new Error("Primary key hash does not match expected 2 bytes");
      }

      verifySignature(signature, primaryKeyPacket.packetData, hash);

      /*
      dir({
        name: "Version 6 public key signature verification data",
        sigTypeName: signature.sigTypeName,
        hash,
        hashInput,
        expectedLast: signature.lastTwoBytesOfHash,
      });
      */
    }

    const subkeyPacket = packetsShifting.shift();
    if (!subkeyPacket || subkeyPacket.parsedPacket.type !== "public key") {
      throw new Error("No subkey packet found in transferable public key");
    }
    const subkeySignaturePacket = packetsShifting.shift();
    if (!subkeySignaturePacket || subkeySignaturePacket.parsedPacket.type !== "signature") {
      throw new Error("No subkey signature packet found in transferable public key");
    }
    {
      const signature = subkeySignaturePacket.parsedPacket;
      const hashInput = getSignatureHashingData({
        salt: signature.salt,
        version: signature.version,
        sigTypeName: signature.sigTypeName,
        data: [primaryKeyPacket.packetData, subkeyPacket.packetData],
        pubkeyAlgoName: signature.pubkeyAlgoName,
        hashAlgoName: signature.hashAlgoName,
        sigHashedSubpackets: signature.hashedSubpackets,
      });
      const hash = getHash(signature.hashAlgoName, hashInput);

      if (
        hash[0] !== signature.lastTwoBytesOfHash[0] ||
        hash[1] !== signature.lastTwoBytesOfHash[1]
      ) {
        throw new Error("Subkey hash does not match expected 2 bytes");
      }

      verifySignature(signature, primaryKeyPacket.packetData, hash);

      /*
      dir({
        name: "Version 6 subkey signature verification data",
        sigTypeName: signature.sigTypeName,
        hash,
        hashInput,
        expectedLast: signature.lastTwoBytesOfHash,
      });
      */
    }
    if (packetsShifting.length !== 0) {
      throw new Error("Extra packets found in transferable public key");
    }
  } else {
    throw new Error(`Unsupported public key version: ${version}`);
  }
  // TODO: Read this packets
  // [Revocation Signature]
  // [Direct Key Signature...]

  // [User ID or User Attribute [Signature...]]...
  while (packetsShifting.length > 0 && packetsShifting[0].parsedPacket.type === "user id") {
    const userIdPacket = packetsShifting.shift();
    if (!userIdPacket || userIdPacket.parsedPacket.type !== "user id") {
      throw new Error("Internal error");
    }

    // todo
  }

  // todo: Expect that packetsShifting is empty for now

  return originalPackets;
}

// /**
//  * @template {PacketType} T
//  * @param {ReturnType<typeof parsePackets>} packets
//  * @param {T} type
//  * @returns {PacketOfType<T>[]}
//  */
// function consumePacketOfType(packets, type) {
//   if (packets.length === 0) {
//     return [];
//   }
//   if (packets[0].parsedPacket.type !== type) {
//     return [];
//   }
//   /** @type {PacketOfType<T>[]} */
//   const out = [];
//
//   while (packets.length > 0 && packets[0].parsedPacket.type === type) {
//     const data = packets.shift();
//     if (!data) {
//       throw new Error("Internal error");
//     }
//     const parsedPacket = data.parsedPacket;
//     if (parsedPacket.type === type) {
//       throw new Error("Internal error");
//     }
//     out.push(parsedPacket);
//   }
//   return out;
// }
