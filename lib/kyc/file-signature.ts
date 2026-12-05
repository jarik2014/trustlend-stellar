/**
 * Magic-byte detection for uploaded documents.
 *
 * Browsers set `File.type` from the file extension on the user's machine, so it is
 * entirely client-controlled: renaming `payload.html` to `id.png` yields
 * `image/png` without the bytes ever being checked. Anything that stores user
 * uploads under a key derived from that header can be tricked into storing a
 * file whose real content does not match the declared type.
 *
 * This module inspects the leading bytes instead and returns the MIME type and
 * the extension we are willing to store the file under.
 */

export interface DetectedFileType {
  /** MIME type derived from the file header, never from user input. */
  mime: string;
  /** Extension derived from the same header. */
  ext: string;
}

/** How many leading bytes any check here may need. */
export const SIGNATURE_BYTES = 12;

function startsWith(bytes: Uint8Array, signature: readonly number[], offset = 0): boolean {
  if (bytes.length < offset + signature.length) return false;
  for (let i = 0; i < signature.length; i += 1) {
    if (bytes[offset + i] !== signature[i]) return false;
  }
  return true;
}

const JPEG = [0xff, 0xd8, 0xff] as const;
const PNG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] as const;
const RIFF = [0x52, 0x49, 0x46, 0x46] as const; // "RIFF"
const WEBP = [0x57, 0x45, 0x42, 0x50] as const; // "WEBP" at offset 8
const PDF = [0x25, 0x50, 0x44, 0x46] as const; // "%PDF"

/**
 * Identifies a supported document from its signature bytes.
 * Returns `null` for anything that is not JPEG, PNG, WebP or PDF.
 */
export function detectFileType(bytes: Uint8Array | ArrayBuffer): DetectedFileType | null {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);

  if (startsWith(buf, JPEG)) return { mime: "image/jpeg", ext: "jpg" };
  if (startsWith(buf, PNG)) return { mime: "image/png", ext: "png" };
  // WebP is a RIFF container: "RIFF" + size (4 bytes) + "WEBP".
  if (startsWith(buf, RIFF) && startsWith(buf, WEBP, 8)) return { mime: "image/webp", ext: "webp" };
  if (startsWith(buf, PDF)) return { mime: "application/pdf", ext: "pdf" };

  return null;
}
