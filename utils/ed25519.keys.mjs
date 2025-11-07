import { asn1serialize } from "../ui/utils/asn1.mjs";
import { bufToBase64 } from "../ui/utils/base64tobuf.mjs";

/**
 *
 * @param {import("../lib-ed25519/ed25519.types.js").Key} key
 */
export function exportEd25519PublicKey(key) {
  /** @type {import("../ui/utils/asn1.mjs").Asn1} */
  const asn1 = {
    type: "sequence",
    value: [
      {
        type: "sequence",
        value: [
          {
            type: "oid",
            value: new Uint8Array([0x2b, 0x65, 0x70]),
          },
        ],
      },
      {
        type: "bitstring",
        value: key,
      },
    ],
  };
  const serialized = asn1serialize(asn1);
  const data = [
    "-----BEGIN PUBLIC KEY-----",
    bufToBase64(serialized),
    "-----END PUBLIC KEY-----",
    "",
  ].join("\n");
  return data;
}
