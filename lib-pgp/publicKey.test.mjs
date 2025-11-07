import { describe, it } from "node:test";
import assert from "node:assert";
import { areBufsEqual, packArmored, parseArmored } from "./utils.mjs";
import { parseTransferablePublicKey } from "./transferrablePublicKey.parse.mjs";
import { addPacketHeader, packPackets } from "./packets.pack.mjs";
import { privKeyToPubKey } from "../lib-multisig/utils.mjs";
import {
  getPrivateKeyExport,
  getPublicKeyExport,
} from "./transferrablePublicKey.pack.mjs";
import { makeEd25519Signature } from "../utils/signatures.algos.mjs";
import { ed25519pointToX25519point } from "../lib-ed25519/x25519.mjs";
import { parsePackets } from "./packets.read.mjs";
import { hex_to_array } from "../utils/bytes.mjs";
import { sha256 } from "../lib-hashes/sha256.mjs";
import { getSecretKeysFromEd25519Secret } from "../lib-ed25519/utils.mjs";

describe("PGP Public Key parse and verify", () => {
  describe("v6 public key", () => {
    const v6publicKey = `
-----BEGIN PGP PUBLIC KEY BLOCK-----
Comment: https://www.rfc-editor.org/rfc/rfc9580.html#appendix-A.3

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

    it("should parse v6 public key", async () => {
      const { data, isCrcOk } = parseArmored(v6publicKey);
      assert.strictEqual(isCrcOk, null, "CRC should be absent");

      assert.ok(data.length > 0, "Parsed data should not be empty");
      const parsed = parseTransferablePublicKey(data);
      // Just should not throw

      {
        {
          for (const packet of parsed) {
            const packed = packPackets([packet], true);

            assert.deepStrictEqual(
              packed,
              addPacketHeader(packet.packetData, packet.packetTypeName, true),
              ` Re-packed individual packet should match original for packet type ${packet.parsedPacket.type}`
            );
          }
        }
        const packed = packPackets(parsed, true);
        assert.deepStrictEqual(
          packed,
          data,
          "Re-packed public key should match original"
        );
        const parsedAgain = parseTransferablePublicKey(packed);
        assert.deepStrictEqual(
          parsedAgain,
          parsed,
          "Re-parsed public key should match original"
        );
      }
    });
  });
});

describe("PGP Public Key parse and verify", () => {
  describe("v4 public key", () => {
    const v4publicKey = `
-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEaQXd4RYJKwYBBAHaRw8BAQdA6T5sZ6eit5i+U6FoTFfbfA4HGMD6oH0uBE7J
Ecg49S60MERlbW8gbmFtZSBmb3IgdGVzdGluZyA8c29tZWVtYWlsQHNvbWVkb21h
aW4ub3JnPoiWBBMWCAA+FiEEjZOi0E/lDfiKapevieqAbR9N9NAFAmkF3eECGyMF
CS8F7L8FCwkIBwIGFQoJCAsCBBYCAwECHgECF4AACgkQieqAbR9N9NDCeAD+I0xZ
W3J7K2CPRiWchvHIUjdaEpGX7YHnhG2VVDE+HHUBAOHFHSANBU7bHgrXNfGeADBD
3VTF1HfcVfkEXFrg2AIGuDgEaQXd4RIKKwYBBAGXVQEFAQEHQKtKAVrgoVObxctJ
JPhnrVqS/90Vpl2jizR3wOPWcPNNAwEIB4h+BBgWCAAmFiEEjZOi0E/lDfiKapev
ieqAbR9N9NAFAmkF3eECGwwFCS8F7L8ACgkQieqAbR9N9NCRlgEA78iApxybnNp4
Jlxc5prp9OAzMthcUeQ+59p2PPMMCM8BAKlZQJKV28OSeCDemm22bokDHWoqI+9P
8iX0eP8fqLIE
=7YQ8
-----END PGP PUBLIC KEY BLOCK-----
`;

    it("should parse v6 public key", async () => {
      const { data, isCrcOk } = parseArmored(v4publicKey);
      assert.strictEqual(isCrcOk, true, "CRC should be valid");
      assert.ok(data.length > 0, "Parsed data should not be empty");
      const parsed = parseTransferablePublicKey(data);
      // Just should not throw

      {
        {
          for (const packet of parsed) {
            const packed = packPackets([packet], false);

            assert.deepStrictEqual(
              packed,
              addPacketHeader(packet.packetData, packet.packetTypeName, false),
              ` Re-packed individual packet should match original for packet type ${packet.parsedPacket.type}`
            );
          }
        }

        const packed = packPackets(parsed);
        assert.deepStrictEqual(
          packed,
          data,
          "Re-packed public key should match original"
        );
        const parsedAgain = parseTransferablePublicKey(packed);
        assert.deepStrictEqual(
          parsedAgain,
          parsed,
          "Re-parsed public key should match original"
        );
      }
    });
  });
});

describe("Generate and sign", () => {
  it("v4 public key", async () => {
    const privateKey = new Uint8Array(
      hex_to_array(
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddee00"
      )
    );
    assert.ok(privateKey.length === 32, "Private key should be 32 bytes");
    const public_key = new Uint8Array(privKeyToPubKey(privateKey));

    /** @type {import("./transferrablePublicKey.pack.mjs").PgpCertificateParams} */
    const params = {
      publicKey: public_key,
      x25519publicKey: ed25519pointToX25519point(public_key),
      name: "0000 Generated Demo",
      email: "0000@example.com",
      startDate: new Date("2024-01-01T00:00:00Z"),
      endDate: new Date("2045-01-01T00:00:00Z"),
      v: 1,
    };

    const { certBinaryData, signMessagesData } = getPublicKeyExport(params);

    const signatures = signMessagesData.map((message) => {
      const sig = makeEd25519Signature(
        privateKey,
        new Uint8Array(sha256(privateKey.buffer)),
        message
      );
      const r = new Uint8Array(sig.slice(0, 32));
      const s = new Uint8Array(sig.slice(32, 64));
      return { r, s };
    });

    const { certBinaryData: signedCertBinaryData } = getPublicKeyExport(
      params,
      signatures
    );
    const certArmored = packArmored("PUBLIC KEY BLOCK", signedCertBinaryData, {
      Comment: "Testing demo key",
    });

    const parsed = parseTransferablePublicKey(signedCertBinaryData);

    /*
    dir({
      parsed: parsed,
    });
    */

    // console.info(`Generated signed public key:\n${certArmored}\n`);
  });
});

describe("Imprort private keys", () => {
  const privExported = `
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
  it("Parsed ok", () => {
    const { data: privData } = parseArmored(privExported);
    const parsed = parseTransferablePublicKey(privData);

    {
      for (const packet of parsed) {
        const packed = packPackets([packet], false);

        assert.deepStrictEqual(
          packed,
          addPacketHeader(packet.packetData, packet.packetTypeName, false),
          ` Re-packed individual packet should match original for packet type ${packet.parsedPacket.type}`
        );
      }
    }

    const packed = packPackets(parsed);
    const parsedAgain = parseTransferablePublicKey(packed);

    assert.deepStrictEqual(
      parsedAgain,
      parsed,
      "Re-parsed public key should match original"
    );
  });
});

describe("Export private keys", () => {
  it("v4 public key", async () => {
    const privateKeyMaterial = new Uint8Array(
      hex_to_array(
        "11112233445566778899aabbccddeeff00112233445566778899aabbccddee00"
      )
    );
    const [privateKey] = getSecretKeysFromEd25519Secret(privateKeyMaterial);

    const publicKey = new Uint8Array(privKeyToPubKey(privateKey));

    const ecdh_public = ed25519pointToX25519point(publicKey);
    const ecdh_private = privateKey;

    assert.ok(privateKey.length === 32, "Private key should be 32 bytes");

    /** @type {import("./transferrablePublicKey.pack.mjs").PgpCertificateParams} */
    const params = {
      publicKey: publicKey,
      x25519publicKey: ecdh_public,
      name: "0000 Generated Demo",
      email: "0000@example.com",
      startDate: new Date("2024-01-01T00:00:00Z"),
      endDate: new Date("2045-01-01T00:00:00Z"),
      v: 1,
    };

    const { certBinaryData: signedCertBinaryData } = getPrivateKeyExport(
      params,
      {
        privateKey: privateKeyMaterial,
        privateKeySecretNonce: new Uint8Array(sha256(privateKey.buffer)),
        x25519privateKey: ecdh_private,
      }
    );
    const certArmored = packArmored("PRIVATE KEY BLOCK", signedCertBinaryData, {
      Comment: "Testing demo key with private key",
    });

    const parsed = parseTransferablePublicKey(signedCertBinaryData);
    /*
    dir({
      parsed,
    });
    */
    // console.info(`Generated signed private key:\n${certArmored}\n`);
  });
});
