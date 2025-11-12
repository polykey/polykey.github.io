import { describe, it } from "node:test";
import assert from "node:assert";
import {
  normalizeCleartextMessage,
  packCleartextSignedMessage,
  parseArmoredSignedMessage,
  verifyCleartextMessageSignature,
} from "./messages.mjs";
import { getHash, getPublicKeyFingerprint, parseArmored } from "./utils.mjs";
import { parsePackets, parseSignaturePacket } from "./packets.read.mjs";
import { getSignatureHashingData, verifySignature } from "./signatures.mjs";
import { sha256 } from "../lib-hashes/sha256.mjs";
import { sha512 } from "../lib-hashes/sha512.mjs";
import { parseTransferablePublicKey } from "./transferrablePublicKey.parse.mjs";
import { packPublicKeyPacket, packSignaturePacket } from "./packets.pack.mjs";
import { getSecretKeysFromEd25519Secret } from "../lib-ed25519/utils.mjs";
import { makeEd25519Signature } from "../utils/signatures.algos.mjs";

const msg1 = `-----BEGIN PGP SIGNED MESSAGE-----

What we need from the grocery store:

- - tofu
- - vegetables
- - noodles

-----BEGIN PGP SIGNATURE-----

wpgGARsKAAAAKQWCY5ijYyIhBssYbE8GCaaX5NUt+mxyKwwfHifBilZwj2Ul7Ce6
2azJAAAAAGk2IHZJX1AhiJD39eLuPBgiUU9wUA9VHYblySHkBONKU/usJ9BvuAqo
/FvLFuGWMbKAdA+epq7V4HOtAPlBWmU8QOd6aud+aSunHQaaEJ+iTFjP2OMW0KBr
NK2ay45cX1IVAQ==
-----END PGP SIGNATURE-----`;

const key1 = `-----BEGIN PGP PUBLIC KEY BLOCK-----

xioGY4d/4xsAAAAg+U2nu0jWCmHlZ3BqZYfQMxmZu52JGggkLq2EVD34laPCsQYf
GwoAAABCBYJjh3/jAwsJBwUVCg4IDAIWAAKbAwIeCSIhBssYbE8GCaaX5NUt+mxy
KwwfHifBilZwj2Ul7Ce62azJBScJAgcCAAAAAK0oIBA+LX0ifsDm185Ecds2v8lw
gyU2kCcUmKfvBXbAf6rhRYWzuQOwEn7E/aLwIwRaLsdry0+VcallHhSu4RN6HWaE
QsiPlR4zxP/TP7mhfVEe7XWPxtnMUMtf15OyA51YBM4qBmOHf+MZAAAAIIaTJINn
+eUBXbki+PSAld2nhJh/LVmFsS+60WyvXkQ1wpsGGBsKAAAALAWCY4d/4wKbDCIh
BssYbE8GCaaX5NUt+mxyKwwfHifBilZwj2Ul7Ce62azJAAAAAAQBIKbpGG2dWTX8
j+VjFM21J0hqWlEg+bdiojWnKfA5AQpWUWtnNwDEM0g12vYxoWM8Y81W+bHBw805
I8kWVkXU6vFOi+HWvv/ira7ofJu16NnoUkhclkUrk0mXubZvyl4GBg==
-----END PGP PUBLIC KEY BLOCK-----`;

const msg2 = `
-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA256

aaa
bbb
- ------
cccc

d
-----BEGIN PGP SIGNATURE-----

iHUEARYIAB0WIQSNk6LQT+UN+Ipql6+J6oBtH0300AUCaRTulwAKCRCJ6oBtH030
0Ol8AP0bDoAOxTCz5+Ixc+dY6AhtLU/pyHT7Mq+kpcaB3vE6hgEAzQYp3IgfoOvO
mIym3c/qicp8DwUNASVtfokbIztwzwE=
=KKB+
-----END PGP SIGNATURE-----

`;

const key2 = `
-----BEGIN PGP PRIVATE KEY BLOCK-----

lFgEaQXd4RYJKwYBBAHaRw8BAQdA6T5sZ6eit5i+U6FoTFfbfA4HGMD6oH0uBE7J
Ecg49S4AAQD60Xmsylwp2zdFzGMekBDPXy7stqK9RkZ5A3anPMizqRBmtDBEZW1v
IG5hbWUgZm9yIHRlc3RpbmcgPHNvbWVlbWFpbEBzb21lZG9tYWluLm9yZz6IlgQT
FggAPhYhBI2TotBP5Q34imqXr4nqgG0fTfTQBQJpBd3hAhsjBQkvBey/BQsJCAcC
BhUKCQgLAgQWAgMBAh4BAheAAAoJEInqgG0fTfTQwngA/iNMWVtyeytgj0YlnIbx
yFI3WhKRl+2B54RtlVQxPhx1AQDhxR0gDQVO2x4K1zXxngAwQ91UxdR33FX5BFxa
4NgCBpxdBGkF3eESCisGAQQBl1UBBQEBB0CrSgFa4KFTm8XLSST4Z61akv/dFaZd
o4s0d8Dj1nDzTQMBCAcAAP9KybEvT2FZ4PvGoN4OkCXu949P1+lfzz5jrtQduYK1
iBNGiH4EGBYIACYWIQSNk6LQT+UN+Ipql6+J6oBtH0300AUCaQXd4QIbDAUJLwXs
vwAKCRCJ6oBtH0300JGWAQDvyICnHJuc2ngmXFzmmun04DMy2FxR5D7n2nY88wwI
zwEAqVlAkpXbw5J4IN6abbZuiQMdaioj70/yJfR4/x+osgQ=
=+yvj
-----END PGP PRIVATE KEY BLOCK-----
`;

describe("Cleartext Signature Framework", () => {
  for (const [msg, key, info] of [
    [msg1, key1, "msg1 v6"],
    [msg2, key2, "msg2 v4 with secret"],
  ]) {
    it(`Parse and validate signed message ${info}`, async () => {
      const { message, signatureArmored } = parseArmoredSignedMessage(msg);

      const sigUnarmored = parseArmored(signatureArmored);
      const sigPackets = parsePackets(sigUnarmored.data);
      const sigPacket = sigPackets
        .map((p) => p.parsedPacket)
        .find(
          (p) => p.type === "signature" && p.sigTypeName === "Text Signature"
        );
      assert.ok(sigPacket);
      if (
        !(
          sigPacket.type === "signature" &&
          sigPacket.sigTypeName === "Text Signature"
        )
      ) {
        throw new Error("Typecheck error");
      }

      const keyPacket = parseTransferablePublicKey(parseArmored(key).data)[0]
        .parsedPacket;
      if (keyPacket.type !== "public key" && keyPacket.type !== "secret key") {
        throw new Error("Key packet is not public or private key");
      }

      verifyCleartextMessageSignature(keyPacket, message, sigPacket);
    });
  }

  describe("Creates valid signature", () => {
    const keyPacket = parseTransferablePublicKey(parseArmored(key2).data)[0]
      .parsedPacket;
    if (keyPacket.type !== "secret key") {
      throw new Error("Key packet is not public or private key");
    }
    if (keyPacket.pubkeyAlgoName !== "EdDSALegacy") {
      throw new Error("Key packet is not EdDSALegacy");
    }
    if (keyPacket.version !== 4) {
      throw new Error("Key packet is not version 4");
    }

    const message = `aaa
bbb  \t 
------
cccc`;
    it("msg2 sign and verify", () => {
      const normalizedMessage = normalizeCleartextMessage(message);

      const hashAlgo = "SHA512";

      const primaryPublicKeyPacketBuf = packPublicKeyPacket({
        version: 4,
        pubkeyAlgoName: "EdDSALegacy",
        pubkey: keyPacket.pubkey,
        timestamp: keyPacket.timestamp,
        isSubKey: false,
        oidName: "Ed25519Legacy",
        type: "public key",
      });
      const mainKeyFingerprint = getPublicKeyFingerprint(
        primaryPublicKeyPacketBuf,
        4
      );

      /** @type {ReturnType<typeof parseSignaturePacket>} */
      const sigPacket = {
        type: "signature",
        version: keyPacket.version,
        lastTwoBytesOfHash: new Uint8Array(2),
        hashAlgoName: hashAlgo,
        pubkeyAlgoName: keyPacket.pubkeyAlgoName,
        sigTypeName: "Text Signature",
        hashedSubpackets: [
          {
            isCritical: false,
            typeName: "Issuer Fingerprint",
            version: 4,
            fingerprint: mainKeyFingerprint,
          },
          {
            isCritical: false,
            typeName: "Signature Creation Time",
            timestamp: Math.floor(Date.now() / 1000),
          },
        ],
        unhashedSubpackets: [
          {
            isCritical: false,
            typeName: "Issuer Key ID",
            keyid: mainKeyFingerprint.slice(-8),
          },
        ],
        salt: null,
        signature: {
          r: new Uint8Array(0),
          s: new Uint8Array(0),
        },
      };

      const hashingData = getSignatureHashingData({
        salt: null,
        version: keyPacket.version,
        pubkeyAlgoName: keyPacket.pubkeyAlgoName,
        sigHashedSubpackets: sigPacket.hashedSubpackets,
        data: [new TextEncoder().encode(normalizedMessage)],
        hashAlgoName: hashAlgo,
        sigTypeName: "Text Signature",
      });
      const hash = getHash(hashAlgo, hashingData);

      const [privKey, privKeyNonceBase] = getSecretKeysFromEd25519Secret(
        keyPacket.secretkey
      );
      const sig = makeEd25519Signature(privKey, privKeyNonceBase, hash);

      sigPacket.signature.r = new Uint8Array(sig.slice(0, 32));
      sigPacket.signature.s = new Uint8Array(sig.slice(32, 64));

      sigPacket.lastTwoBytesOfHash[0] = hash[0];
      sigPacket.lastTwoBytesOfHash[1] = hash[1];

      const msgText = packCleartextSignedMessage(
        normalizedMessage,
        sigPacket,
        false
      );

      console.info(msgText);
      {
        const { message, signatureArmored } =
          parseArmoredSignedMessage(msgText);

        const sigUnarmored = parseArmored(signatureArmored);
        const sigPackets = parsePackets(sigUnarmored.data);
        const sigPacket = sigPackets
          .map((p) => p.parsedPacket)
          .find(
            (p) => p.type === "signature" && p.sigTypeName === "Text Signature"
          );
        assert.ok(sigPacket);
        if (
          !(
            sigPacket.type === "signature" &&
            sigPacket.sigTypeName === "Text Signature"
          )
        ) {
          throw new Error("Typecheck error");
        }

        verifyCleartextMessageSignature(keyPacket, message, sigPacket);
      }
    });
  });
});
