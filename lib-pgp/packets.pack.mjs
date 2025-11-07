import { assertNever } from "../utils/assertNever.mjs";
import { joinBuffers } from "../utils/bytes.mjs";
import {
  hashNameToId,
  oids,
  packetTypeNameToId,
  pubkeyAlgoIdToName,
  pubkeyAlgoNameToId,
  signatureSubPacketTypeNameToId,
  sigTypeNameToId,
  symmetricNameToId,
} from "./names.mjs";
import {
  parsePackets,
  parsePublicOrPrivateKeyPacket,
  parseSignaturePacket,
  parseUserIdPacket,
  readKDFParams,
  readSignatureSubPacket,
  readSignatureSubPackets,
} from "./packets.read.mjs";
import { packMpiData } from "./utils.mjs";

/**
 *
 * @param {Uint8Array<ArrayBuffer>} packet
 * @param {import("./names.mjs").PacketTypeName} typeName
 * @param {boolean} isNewFormat
 */
export function addPacketHeader(packet, typeName, isNewFormat) {
  if (isNewFormat) {
    const typeId = packetTypeNameToId(typeName);
    if (typeId > 0b111111) {
      throw new Error("New format packet type id too large");
    }
    const firstByte = 0b11000000 | typeId;
    const length = packet.length;
    let lengthBuf;
    if (length < 192) {
      lengthBuf = new Uint8Array([length]);
    } else if (length <= 8383) {
      const len = length - 192;
      lengthBuf = new Uint8Array([((len >> 8) & 0xff) + 192, len & 0xff]);
    } else {
      lengthBuf = new Uint8Array([
        0xff,
        (length >> 24) & 0xff,
        (length >> 16) & 0xff,
        (length >> 8) & 0xff,
        length & 0xff,
      ]);
    }
    return joinBuffers(new Uint8Array([firstByte]), lengthBuf, packet);
  } else {
    const length = packet.length;
    const typeId = packetTypeNameToId(typeName);
    if (typeId > 0b1111) {
      throw new Error("Old format packet type id too large");
    }
    const firstByte = 0b10000000 | (typeId << 2);
    if (length < 256) {
      // one-octet length
      const out = new Uint8Array(2 + length);
      out[0] = firstByte | 0b00;
      out[1] = length;
      out.set(packet, 2);
      return out;
    } else if (length < 65536) {
      // two-octet length
      const out = new Uint8Array(3 + length);
      out[0] = firstByte | 0b01;
      out[1] = (length >> 8) & 0xff;
      out[2] = length & 0xff;
      out.set(packet, 3);
      return out;
    } else {
      // four-octet length
      const out = new Uint8Array(5 + length);
      out[0] = firstByte | 0b10;
      out[1] = (length >> 24) & 0xff;
      out[2] = (length >> 16) & 0xff;
      out[3] = (length >> 8) & 0xff;
      out[4] = length & 0xff;
      out.set(packet, 5);
      return out;
    }
  }
}

/**
 * @param {Uint8Array<ArrayBuffer>} oidBuf
 */
export function packOid(oidBuf) {
  return new Uint8Array([oidBuf.length, ...oidBuf]);
}

/**
 *
 * @param {ReturnType<typeof readKDFParams>[0]} kdfParams
 */
export function packKdfParams(kdfParams) {
  return new Uint8Array([
    3,
    1,
    hashNameToId(kdfParams.hashName),
    symmetricNameToId(kdfParams.symmetricAlgoName),
  ]);
}

/**
 *
 * @param {ReturnType<typeof parsePublicOrPrivateKeyPacket>} packet
 */
export function packPublicKeyPacket(packet) {
  const outBufs = [
    new Uint8Array([packet.version]),
    new Uint8Array([
      packet.timestamp >>> 24,
      (packet.timestamp >>> 16) & 0xff,
      (packet.timestamp >>> 8) & 0xff,
      packet.timestamp & 0xff,
    ]),
    new Uint8Array([pubkeyAlgoNameToId(packet.pubkeyAlgoName)]),
  ];

  if (packet.version === 6) {
    if (
      packet.pubkeyAlgoName === "Ed25519" ||
      packet.pubkeyAlgoName === "X25519"
    ) {
      outBufs.push(
        new Uint8Array([0, 0, 0, 32]) // length of key material in bytes
      );
    } else {
      throw new Error("Not implemented yet");
    }
  }

  if (packet.pubkeyAlgoName === "EdDSALegacy") {
    if (packet.version === 6) {
      throw new Error("Not implemented yet");
    }

    outBufs.push(packOid(oids.Ed25519Legacy));

    outBufs.push(
      packMpiData(joinBuffers(new Uint8Array([0x40]), packet.pubkey))
    );
    if (packet.type === "secret key") {
      outBufs.push(new Uint8Array([0x00])); // No encryption
      const mpi = packMpiData(packet.secretkey);
      outBufs.push(mpi);
      const checksum = mpi.reduce((acc, curr) => acc + curr, 0) % 65536;
      outBufs.push(new Uint8Array([(checksum >> 8) & 0xff, checksum & 0xff]));
    }
  } else if (packet.pubkeyAlgoName === "ECDH") {
    if (packet.version === 6) {
      throw new Error("Not implemented yet");
    }

    outBufs.push(packOid(oids.Curve25519Legacy));

    outBufs.push(
      packMpiData(joinBuffers(new Uint8Array([0x40]), packet.pubkey))
    );
    outBufs.push(packKdfParams(packet.kdfParams));
    if (packet.type === "secret key") {
      outBufs.push(new Uint8Array([0x00])); // No encryption
      const mpi = packMpiData(new Uint8Array([...packet.secretkey].reverse()));
      outBufs.push(mpi);
      const checksum = mpi.reduce((acc, curr) => acc + curr, 0) % 65536;
      outBufs.push(new Uint8Array([(checksum >> 8) & 0xff, checksum & 0xff]));
    }
  } else if (
    packet.pubkeyAlgoName === "Ed25519" ||
    packet.pubkeyAlgoName === "X25519"
  ) {
    outBufs.push(packet.pubkey);
  } else {
    assertNever(packet);
  }

  return joinBuffers(...outBufs);
}

/**
 *
 * @param {Pick<ReturnType<typeof parseUserIdPacket>, 'text'>} packet
 */
export function packUserIdPacket(packet) {
  return new Uint8Array(new TextEncoder().encode(packet.text));
}

/**
 * @param {ReturnType<typeof readSignatureSubPacket>[0]} packet
 * @param {4|6} version
 */
export function packSignatureSubPacket(packet, version) {
  const out = [
    new Uint8Array([
      signatureSubPacketTypeNameToId(packet.typeName) |
        (packet.isCritical ? 0x80 : 0x00),
    ]),
  ];

  if (packet.typeName === "Issuer Fingerprint") {
    if (version !== packet.version) {
      throw new Error("Issuer Fingerprint subpacket version mismatch");
    }
    if (version === 4) {
      if (packet.fingerprint.length !== 20) {
        throw new Error(
          "Issuer Fingerprint subpacket in version 4 must be 20 bytes long"
        );
      }
      out.push(new Uint8Array([version]));
      out.push(packet.fingerprint);
    } else if (version === 6) {
      if (packet.fingerprint.length !== 32) {
        throw new Error(
          "Issuer Fingerprint subpacket in version 6 must be 32 bytes long"
        );
      }
      out.push(new Uint8Array([version]));
      out.push(packet.fingerprint);
    } else {
      assertNever(version);
    }
  } else if (
    packet.typeName === "Signature Creation Time" ||
    packet.typeName === "Key Expiration Time"
  ) {
    out.push(
      new Uint8Array([
        (packet.timestamp >>> 24) & 0xff,
        (packet.timestamp >>> 16) & 0xff,
        (packet.timestamp >>> 8) & 0xff,
        packet.timestamp & 0xff,
      ])
    );
  } else if (
    packet.typeName === "Key Flags" ||
    packet.typeName === "Preferred Symmetric Ciphers for v1 SEIPD" ||
    packet.typeName === "Preferred Hash Algorithms" ||
    packet.typeName === "Preferred Compression Algorithms" ||
    packet.typeName === "Key Server Preferences" ||
    packet.typeName === "Features" ||
    packet.typeName === "Preferred AEAD Ciphersuites"
  ) {
    out.push(packet.data);
  } else if (packet.typeName === "Issuer Key ID") {
    if (version > 4) {
      throw new Error(
        "Issuer Key ID subpacket is only valid in version 4 or lower"
      );
    }
    out.push(new Uint8Array(packet.keyid));
  } else {
    assertNever(packet);
  }

  const length = out.reduce((acc, curr) => acc + curr.length, 0);
  let lengthBuf;
  if (length < 192) {
    lengthBuf = new Uint8Array([length]);
  } else if (length <= 8383) {
    // TODO: Check
    const len = length - 192;
    lengthBuf = new Uint8Array([((len >> 8) & 0xff) + 192, len & 0xff]);
  } else {
    lengthBuf = new Uint8Array([
      0xff,
      (length >> 24) & 0xff,
      (length >> 16) & 0xff,
      (length >> 8) & 0xff,
      length & 0xff,
    ]);
  }
  out.unshift(lengthBuf);

  return joinBuffers(...out);
}

/**
 * @param {ReturnType<typeof readSignatureSubPacket>[0][]} packets
 * @param {4|6} version
 */
export function packSignatureSubPackets(packets, version) {
  return joinBuffers(
    ...packets.map((subpacket) => packSignatureSubPacket(subpacket, version))
  );
}

/**
 * @param {ReturnType<typeof parseSignaturePacket>} packet
 */
export function packSignaturePacket(packet) {
  const outBufs = [
    new Uint8Array([
      packet.version,

      sigTypeNameToId(packet.sigTypeName),
      pubkeyAlgoNameToId(packet.pubkeyAlgoName),
      hashNameToId(packet.hashAlgoName),
    ]),
  ];

  {
    const hashedSubpackets = packSignatureSubPackets(
      packet.hashedSubpackets,
      packet.version
    );

    if (packet.version === 4) {
      outBufs.push(
        new Uint8Array([
          (hashedSubpackets.length >> 8) & 0xff,
          hashedSubpackets.length & 0xff,
        ])
      );
    } else if (packet.version === 6) {
      outBufs.push(
        new Uint8Array([
          (hashedSubpackets.length >> 24) & 0xff,
          (hashedSubpackets.length >> 16) & 0xff,
          (hashedSubpackets.length >> 8) & 0xff,
          hashedSubpackets.length & 0xff,
        ])
      );
    } else {
      assertNever(packet.version);
    }

    outBufs.push(hashedSubpackets);
  }

  {
    const unhashedSubpackets = packSignatureSubPackets(
      packet.unhashedSubpackets,
      packet.version
    );

    if (packet.version === 4) {
      outBufs.push(
        new Uint8Array([
          (unhashedSubpackets.length >> 8) & 0xff,
          unhashedSubpackets.length & 0xff,
        ])
      );
    } else if (packet.version === 6) {
      outBufs.push(
        new Uint8Array([
          (unhashedSubpackets.length >> 24) & 0xff,
          (unhashedSubpackets.length >> 16) & 0xff,
          (unhashedSubpackets.length >> 8) & 0xff,
          unhashedSubpackets.length & 0xff,
        ])
      );
    } else {
      assertNever(packet.version);
    }
    outBufs.push(unhashedSubpackets);
  }

  outBufs.push(packet.lastTwoBytesOfHash);
  if (packet.version === 6) {
    if (packet.salt) {
      outBufs.push(new Uint8Array([packet.salt.length]));
      outBufs.push(packet.salt);
    }
  }

  if (packet.pubkeyAlgoName === "EdDSALegacy") {
    outBufs.push(packMpiData(packet.signature.r));
    outBufs.push(packMpiData(packet.signature.s));
  } else if (packet.pubkeyAlgoName === "Ed25519") {
    outBufs.push(packet.signature.r);
    outBufs.push(packet.signature.s);
  } else {
    throw new Error(
      "Only EdDSALegacy signatures are supported, got: " + packet.pubkeyAlgoName
    );
  }

  return joinBuffers(...outBufs);
}

/**
 *
 * @param {ReturnType<typeof parsePackets>} packets
 */
export function packPackets(packets, isNewFormat = false) {
  const outBufs = packets.map((packetData) => {
    const parsed = packetData.parsedPacket;
    if (parsed.type === "signature") {
      return addPacketHeader(
        packSignaturePacket(parsed),
        "Signature Packet",
        isNewFormat
      );
    } else if (parsed.type === "user id") {
      return addPacketHeader(
        packUserIdPacket(parsed),
        "User ID Packet",
        isNewFormat
      );
    } else if (parsed.type === "public key" || parsed.type === "secret key") {
      return addPacketHeader(
        packPublicKeyPacket(parsed),
        !parsed.secretkey
          ? !parsed.isSubKey
            ? "Public Key Packet"
            : "Public Subkey Packet"
          : !parsed.isSubKey
          ? "Secret Key Packet"
          : "Secret Subkey Packet",
        isNewFormat
      );
    } else {
      throw new Error(`Unknown packet type: ${parsed.type}`);
    }
  });

  return joinBuffers(...outBufs);
}
