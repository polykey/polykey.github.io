import { describe, it } from "node:test";
import assert from "node:assert";
import { parseArmored } from "./utils.mjs";
import { parsePackets } from "./packets.read.mjs";
import { array_to_hex, hex_to_array, joinBuffers } from "../utils/bytes.mjs";
import { x25519sharedSecret } from "../lib-ed25519/x25519.mjs";
import { hkdf } from "./hkdf.mjs";

// https://www.rfc-editor.org/rfc/rfc9580.html#appendix-A.8.5
const messageRaw = `-----BEGIN PGP MESSAGE-----

wV0GIQYSyD8ecG9jCP4VGkF3Q6HwM3kOk+mXhIjR2zeNqZMIhRmHzxjV8bU/gXzO
WgBM85PMiVi93AZfJfhK9QmxfdNnZBjeo1VDeVZheQHgaVf7yopqR6W1FT6NOrfS
aQIHAgZhZBZTW+CwcW1g4FKlbExAf56zaw76/prQoN+bAzxpohup69LA7JW/Vp0l
yZnuSj3hcFj0DfqLTGgr4/u717J+sPWbtQBfgMfG9AOIwwrUBqsFE9zW+f1zdlYo
bhF30A+IitsxxA==
-----END PGP MESSAGE-----`;

const privMaterial = new Uint8Array([
  0x4d, 0x60, 0x0a, 0x4f, 0x79, 0x4d, 0x44, 0x77, 0x5c, 0x57, 0xa2, 0x6e, 0x0f,
  0xee, 0xfe, 0xd5, 0x58, 0xe9, 0xaf, 0xff, 0xd6, 0xad, 0x0d, 0x58, 0x2d, 0x57,
  0xfb, 0x2b, 0xa2, 0xdc, 0xed, 0xb8,
]);

const privExported = `
-----BEGIN PGP PRIVATE KEY BLOCK-----

xUsGY4d/4xsAAAAg+U2nu0jWCmHlZ3BqZYfQMxmZu52JGggkLq2EVD34laMAGXKB
exK+cH6NX1hs5hNhIB00TrJmosgv3mg1ditlsLfCsQYfGwoAAABCBYJjh3/jAwsJ
BwUVCg4IDAIWAAKbAwIeCSIhBssYbE8GCaaX5NUt+mxyKwwfHifBilZwj2Ul7Ce6
2azJBScJAgcCAAAAAK0oIBA+LX0ifsDm185Ecds2v8lwgyU2kCcUmKfvBXbAf6rh
RYWzuQOwEn7E/aLwIwRaLsdry0+VcallHhSu4RN6HWaEQsiPlR4zxP/TP7mhfVEe
7XWPxtnMUMtf15OyA51YBMdLBmOHf+MZAAAAIIaTJINn+eUBXbki+PSAld2nhJh/
LVmFsS+60WyvXkQ1AE1gCk95TUR3XFeibg/u/tVY6a//1q0NWC1X+yui3O24wpsG
GBsKAAAALAWCY4d/4wKbDCIhBssYbE8GCaaX5NUt+mxyKwwfHifBilZwj2Ul7Ce6
2azJAAAAAAQBIKbpGG2dWTX8j+VjFM21J0hqWlEg+bdiojWnKfA5AQpWUWtnNwDE
M0g12vYxoWM8Y81W+bHBw805I8kWVkXU6vFOi+HWvv/ira7ofJu16NnoUkhclkUr
k0mXubZvyl4GBg==
-----END PGP PRIVATE KEY BLOCK-----
`;

describe("PGP Packets Read", () => {
  it("should read ECDH Encrypted Session Key Packet", async () => {
    const { data: privData } = parseArmored(privExported);
    const privKeyPackets = parsePackets(privData);
    const privSubKeyPacket = privKeyPackets[2];
    if (
      !privSubKeyPacket ||
      privSubKeyPacket.parsedPacket.type !== "secret key"
    ) {
      throw new Error("No secret key packet found");
    }

    const { data } = parseArmored(messageRaw);
    const packets = parsePackets(data);

    const pkesk = packets[0];
    if (
      !pkesk ||
      pkesk.parsedPacket.type !== "Public Key Encrypted Session Key Packet"
    ) {
      throw new Error("No Public Key Encrypted Session Key Packet found");
    }
    const msg = packets[1];
    if (
      !msg ||
      msg.parsedPacket.type !==
        "Symmetrically Encrypted and Integrity Protected Data Packet"
    ) {
      throw new Error(
        "No Symmetrically Encrypted and Integrity Protected Data Packet found"
      );
    }

    assert.deepStrictEqual(
      pkesk.parsedPacket.ephemeralKeyBuf,
      hex_to_array(
        `87 cf 18 d5 f1 b5 3f 81 7c ce 5a 00 4c f3 93 cc` +
          `89 58 bd dc 06 5f 25 f8 4a f5 09 b1 7d d3 67 64`
      ),
      "ephemeral key mismatch"
    );

    const sharedPointExpected = hex_to_array(
      "67 e3 0e 69 cd c7 ba b2 a2 68 0d 78 ac a4 6a 2f" +
        "8b 6e 2a e4 4d 39 8b dc 6f 92 c5 ad 4a 49 25 14"
    );

    const sharedPoint = x25519sharedSecret(
      privSubKeyPacket.parsedPacket.secretkey,
      pkesk.parsedPacket.ephemeralKeyBuf
    );

    assert.deepStrictEqual(sharedPoint, sharedPointExpected);

    const hkdfOut = hkdf(
      joinBuffers(
        pkesk.parsedPacket.ephemeralKeyBuf,
        privSubKeyPacket.parsedPacket.pubkey,
        sharedPoint
      ),
      new Uint8Array(0),
      new TextEncoder().encode("OpenPGP X25519"),
      "SHA256",
      16
    );

    assert.deepStrictEqual(
      array_to_hex(hkdfOut),
      "f6 6d ad cf f6 45 92 23 9b 25 45 39 b6 4f f6 07".replace(/ /g, "")
    );

    const expectedSessionKey = hex_to_array(
      "dd 70 8f 6f a1 ed 65 11 4d 68 d2 34 3e 7c 2f 1d"
    );

    {
      const kek = await crypto.subtle.importKey(
        "raw",
        hkdfOut,
        { name: "AES-KW" },
        false,
        ["unwrapKey"]
      );
      const unwrappedKey = await crypto.subtle.unwrapKey(
        "raw", // format of the unwrapped key output
        pkesk.parsedPacket.symmetricKeyEncoded,
        kek,
        { name: "AES-KW" }, // wrapping algorithm (RFC3394)
        { name: "AES-GCM", length: 256 }, // target algorithm for the unwrapped key
        true, // extractable
        ["encrypt", "decrypt"] // usages (adjust as needed)
      );
      // export raw bytes of the unwrapped key
      const raw = await crypto.subtle.exportKey("raw", unwrappedKey);

      assert.deepStrictEqual(new Uint8Array(raw), expectedSessionKey);
    }
    // ESK
    // https://www.rfc-editor.org/rfc/rfc9580.html#name-sample-version-6-public-key

    // ([privSubKeyPacket, pkesk, msg]);
  });
});
