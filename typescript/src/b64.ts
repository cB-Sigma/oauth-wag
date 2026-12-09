const B64U = /^[A-Za-z0-9_-]*$/;

export function b64uEncode(data: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < data.length; i++) bin += String.fromCharCode(data[i]!);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Decode canonical, unpadded base64url; throws otherwise. */
export function b64uDecode(text: string): Uint8Array {
  if (!B64U.test(text) || text.length % 4 === 1) throw new Error("not unpadded base64url");
  const b64 = text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  if (b64uEncode(out) !== text) throw new Error("non-canonical base64url");
  return out;
}

export const utf8 = new TextEncoder();
export const utf8Strict = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
