import { packOid, packPublicKeyPacket } from "./packets.pack.mjs";
import {
  parsePackets,
  parsePublicOrPrivateKeyPacket,
} from "./packets.read.mjs";
import {
  getPrivateKeyExport,
  getPublicKeyExport,
} from "./transferrablePublicKey.pack.mjs";
import { getPublicKeyFingerprint, kdf, parseArmored } from "./utils.mjs";
import { makeEd25519Signature } from "../utils/signatures.algos.mjs";
import assert from "node:assert";
import { hkdf } from "./hkdf.mjs";
import {
  ed25519pointToX25519point,
  x25519secretToPublicKey,
  x25519sharedSecret,
} from "../lib-ed25519/x25519.mjs";
import {
  hashNameToId,
  oids,
  pubkeyAlgoNameToId,
  symmetricNameToId,
} from "./names.mjs";
import { ge_frombytes, p } from "../lib-ed25519/ed25519.mjs";
import { bigint_to_array_LE } from "../utils/bytes.mjs";
import { parseTransferablePublicKey } from "./transferrablePublicKey.parse.mjs";
import { describe, it } from "node:test";
import {
  decrypt_message_v4,
  find_message_ecdh_pkesk,
  get_literal_data_packet,
  get_message_ecdh_session_key,
  uncompressDataPacket,
} from "./messages.mjs";

describe("PGP Message Read v4", () => {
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

  const keyPacketsParsed = parseTransferablePublicKey(
    parseArmored(privExported).data
  );

  const x25519keyPacket = keyPacketsParsed[3];
  if (x25519keyPacket.packetTypeName !== "Secret Subkey Packet") {
    throw new Error("No X25519 secret subkey packet found");
  }

  const x25519keyParsed = x25519keyPacket.parsedPacket;

  if (x25519keyParsed.type !== "secret key") {
    throw new Error("No X25519 secret subkey packet found");
  }
  if (x25519keyParsed.pubkeyAlgoName !== "ECDH") {
    throw new Error("ECDH secret subkey packet has invalid pubkey algo name");
  }

  if (x25519keyParsed.version !== 4) {
    throw new Error("ECDH secret subkey packet has invalid version");
  }

  const ecdh_public_fingerprint = getPublicKeyFingerprint(
    packPublicKeyPacket({
      isSubKey: true,
      type: "public key",
      pubkeyAlgoName: x25519keyParsed.pubkeyAlgoName,
      pubkey: x25519keyParsed.pubkey,
      kdfParams: x25519keyParsed.kdfParams,
      oidName: x25519keyParsed.oidName,
      timestamp: x25519keyParsed.timestamp,
      version: x25519keyParsed.version,
    }),
    4
  );

  const ecdh_private = x25519keyParsed.secretkey;

  it("message1", async () => {
    const messageRaw = `
-----BEGIN PGP MESSAGE-----

hF4DZqFJUv8N2eASAQdADwvuo1oVtvTR/ch1uxe2sjAAZk1WJ7H1RziVhEXfLBIw
SXucZZ/l9t4J4ec7ThKIoaMbkquWOiOzMagdeC3/GXbQArAxyRFqIUnP3PxaOIlz
0kkB+GxXpJmwdfuOUvCZb5t2JEObI6ORtEvetqlpmI/VOmyaM9u8DHx2SuSnglgF
VRXccC0tQa4u9dG4CqK52hIhZ2bC1ojb0zTg
=tSj1
-----END PGP MESSAGE-----

`;

    const { data: data1 } = parseArmored(messageRaw);
    const message1packets = parsePackets(data1);

    const pkesk = find_message_ecdh_pkesk(message1packets, x25519keyParsed);

    assert.ok(pkesk, "Failed to get ephemeral key buffer from message 1");

    const sharedPoint = x25519sharedSecret(ecdh_private, pkesk.ephemeralKeyBuf);

    const sessionKey = await get_message_ecdh_session_key(
      message1packets,
      x25519keyParsed,
      sharedPoint
    );
    const decryptedPackets = await decrypt_message_v4(
      message1packets,
      sessionKey.symmetricAlgoName,
      sessionKey.sessionKey
    );
    const literalPacket = await get_literal_data_packet(decryptedPackets);
    const decompressedText = new TextDecoder().decode(literalPacket.data);
    assert.strictEqual(decompressedText, "Test message 1");
  });
  it("message 2: encrypted with signature", async () => {
    const messageRaw = `-----BEGIN PGP MESSAGE-----

hF4DZqFJUv8N2eASAQdA09Rr7ynD0+XFPDv6C98XLCt888RW4ZejPKrGwVYduw0w
wA6od1ZMtnGeuByY0h0IK20e0W6bu8oXibJGd1hIdqfkyENgFioogzP2J2ZUH614
0ukB5k7FRSZ5sWVq2Z+WQmM1BL8/szcJZjeYr2SAL164zuGfVy7kVMK669g1QSSv
kaWjIFOnW7vndoH1OvSSShR2WXG8Euj7FXCKtn/rSLLlX20lT792nPwji5m6+j1C
d7i7p7ZgSpp6ZAeJjWtnGmEww+jgJRU+5a7On00b+5ZE0kn9ehKx1EyLoufgs0rq
g9wkDDaBr1F0ONEwjAUIlj+GHZCQ+18rtcBRnBee/l0jGkxxp+S/l2gO9Tkw6yus
JQrkWTzu7nXT091CZIzZBDUUal1Rjv9zL6JFjg/CeP8MHDGsYdoRQRbEEooT18ub
1yVyWFJYaAY7xx2eYqXuCCh+ZmH4GssMFEpgo8Pvnjz86uDPvnRLu9sVzM+GpO/n
3fCvW2YIjDgSk1hg/Lj3qg+twdxzgA06qJl80AYMEfddhzujFCx00GGMgNN8E4CP
3owE/NW9xvq40e4umBvF7RY1avWqMQiGNZunYr23sCy9cK8aWcHg6O+i/fzxtXLZ
bI9WSVb7NLiv7OBRZS/TslGu9M342sdjeFa5fggfZDue7P6wdtDZK51sIcldF/u7
M+ykrATy8NciXKVFqY1c5c6+KMxdQmrWVjhiuFn4YrniE4ZbSXOnpgJRMSbLq9vF
J0yW+USx4XziTvu7hJl3z7iraoGDHcQq0h8Wth998lcSnRqocXeuX2iUDvIfYP/v
U32t5iXFnb3RnIUKQA==
=uOYs
-----END PGP MESSAGE-----
`;

    const { data: data1 } = parseArmored(messageRaw);
    const message1packets = parsePackets(data1);

    const pkesk = find_message_ecdh_pkesk(message1packets, x25519keyParsed);

    assert.ok(pkesk, "Failed to get ephemeral key buffer from message 1");

    const sharedPoint = x25519sharedSecret(ecdh_private, pkesk.ephemeralKeyBuf);

    const sessionKey = await get_message_ecdh_session_key(
      message1packets,
      x25519keyParsed,
      sharedPoint
    );
    const decryptedPackets = await decrypt_message_v4(
      message1packets,
      sessionKey.symmetricAlgoName,
      sessionKey.sessionKey
    );

    const literalPacket = await get_literal_data_packet(decryptedPackets);
    const decompressedText = new TextDecoder().decode(literalPacket.data);
    assert.strictEqual(decompressedText, "Test msg with signature");
  });

  it("message 3: encrypted to multiple receivers, have signature", async () => {
    const messageRaw = `
    -----BEGIN PGP MESSAGE-----

hF4Dz1bdjSxAzyoSAQdAefelsGIxwXonf+gAQMMSCk7WMxRNuWTH04unMcEMm2cw
nZoTSwVpbQfwOWgp2lU8kULjTHxfwH+z7CwRDHY+lVQXTOedJEUvg2jjjXfP4pTl
hQGMA1tRXPnRZV6rAQv+K9vRT+ck2tyCa4Ig3cYXwgl5ycT8JYojBTWaPkqvTxol
9CA/Gy6WL0owR9f93m6KreYCoLIgJGLMUfkFLcEPZvtf8HsbWs2cQ6kaLE/0FmK4
GXg6X9O6+WI6lXilHf+v9P849UDyDtoNJx64MAH4/28zBARnmKvPeaxJre8yKXql
tJLYOyevHAAboACge9MtyukMkl/OzCkGcshEDVbNjymMmfKhDJ8UGlMThJr3qYJ5
C36HUDns6IJkOIdZhZdRKhJw5M7ei6oU+CcYBnxX6NmyuW4uXQ9kdD/sD1jYgAzd
lVL2ulPj8KWRjO0sEO/e4yjrCLUqh+M6rvEooLMxy1u0KXShpv7beTq/E1gjkBju
iYTdGr5+I6HcmT40MDYE8hHgl8Mh2ufIOSu8/htN/QjIhfG2vx3N9diFmDQl46zX
KJZBrFychFSltCOcIIKFwqtn9+CNuVqEwetA4gnwV6vIJjcchIbO+1p4I9D49HoP
Hymm51uwQPQHI4HkmqkThF4DZqFJUv8N2eASAQdA8GYZfAbn2eIs/FDW5H0+3zl5
0QQU7ksXmG065HIuSh4wjkYGeZgRwJJQpY6+IMo9VCAmpKlMMTFtTx/yNNGelagT
O22NuaJajHMIe/RMCibPjC4ECQMCGgEnciVJ9q//6TkhHFdauyJk+dn3lGjDXA70
G2VcfyfExhZ6RvZAmTlr0ukBgmeCCxqPLu3wKss+wdPJ07xc1+uH+r86kRtS67kZ
mpTlgwqoMX0iA7TP09oBtWcLI2JKZpxIK0/lPlN8lurY0f8C5541k80x8L0M8E9r
m5KpKovvLcFCmxqSEo3fyndv7IPxAx4BpoKcKwPPo7cmalwYd1F5E7t0r6G7MIhj
BfSYeXbXkCBiHnpr4hME5aGScAJPv5wz1qMIA9pSmiY5sjK6+ybsk5daF98asKrE
CUY8VZ/FLq29ZfviIKxy01LmH0oUIW8ocDaOA6bhjDsv5Bjp1BhUj15dQGRyKxyC
V/Qdh69jvhmGTFW9sU52KmjPlQafSbtAFt8H0z9JgHFzsAoEK7L3IAuuC7bCQ/wv
1vXDKueytPDYCnb7keIJWI0ZbWR75aX3h5AaIQI27bjQI6k604qtVKdn2MhDdqd0
WmgD9nMyPUuNMm0pTezMITSJm6urE9f3p+8qIRc7t3YHLd4ZJjQw8//Si5A3xamJ
5xsWxYliSZbWxnv/IkDg53xGIJNEsic+wt9kOEZDwbgn8BRYmCvGxsy8y+//RHsB
Q6cNalO/CBku52Nk0FsAlJ5yGtGVdwdhVAu8BBb61GSB17MuSRgBG3CeOgGQlGnO
/SDr8pweiljQWkz3XdgfzmvK6ryupZLZ94WJNAvpeKkmAzBq6zsEYt7rThw1+D9f
qCRfAUQqmOKveN0Wp9V/5ZlKYb30X82kw21wl4s2/arcqInEv34=
=lIQ0
-----END PGP MESSAGE-----
`;

    const { data: data1 } = parseArmored(messageRaw);
    const message1packets = parsePackets(data1);

    const pkesk = find_message_ecdh_pkesk(message1packets, x25519keyParsed);

    assert.ok(pkesk, "Failed to get ephemeral key buffer from message 1");

    const sharedPoint = x25519sharedSecret(ecdh_private, pkesk.ephemeralKeyBuf);

    const sessionKey = await get_message_ecdh_session_key(
      message1packets,
      x25519keyParsed,
      sharedPoint
    );
    const decryptedPackets = await decrypt_message_v4(
      message1packets,
      sessionKey.symmetricAlgoName,
      sessionKey.sessionKey
    );

    const literalPacket = await get_literal_data_packet(decryptedPackets);
    const decompressedText = new TextDecoder().decode(literalPacket.data);
    assert.strictEqual(
      decompressedText,
      "Test msg with signature and multiple receivers"
    );
  });
});
