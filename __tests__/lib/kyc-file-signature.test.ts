import { describe, it, expect } from "vitest";

import { detectFileType, SIGNATURE_BYTES } from "@/lib/kyc/file-signature";

const bytes = (...values: number[]) => new Uint8Array(values);

/** "RIFF" + 4-byte size + "WEBP" */
const webpHeader = (): Uint8Array => {
  const out = new Uint8Array(12);
  out.set([0x52, 0x49, 0x46, 0x46], 0); // RIFF
  out.set([0x24, 0x00, 0x00, 0x00], 4); // chunk size (irrelevant to detection)
  out.set([0x57, 0x45, 0x42, 0x50], 8); // WEBP
  return out;
};

describe("detectFileType", () => {
  it("recognises JPEG from FFD8FF", () => {
    expect(detectFileType(bytes(0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10))).toEqual({
      mime: "image/jpeg",
      ext: "jpg",
    });
  });

  it("recognises PNG from the 8-byte signature", () => {
    expect(detectFileType(bytes(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a))).toEqual({
      mime: "image/png",
      ext: "png",
    });
  });

  it("recognises WebP as a RIFF container whose form type is WEBP", () => {
    expect(detectFileType(webpHeader())).toEqual({ mime: "image/webp", ext: "webp" });
  });

  it("recognises PDF from %PDF", () => {
    expect(detectFileType(bytes(0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37))).toEqual({
      mime: "application/pdf",
      ext: "pdf",
    });
  });

  it("works with an ArrayBuffer as well as a Uint8Array", () => {
    const raw = bytes(0xff, 0xd8, 0xff, 0xe0);
    expect(detectFileType(raw.buffer as ArrayBuffer)?.mime).toBe("image/jpeg");
  });

  it("rejects HTML that was renamed to .png", () => {
    const html = new TextEncoder().encode("<!DOCTYPE html><html><body>hi");
    expect(detectFileType(html)).toBeNull();
  });

  it("rejects SVG (an XSS vector when served inline)", () => {
    const svg = new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"/>');
    expect(detectFileType(svg)).toBeNull();
  });

  it("rejects a RIFF container that is not WebP (e.g. a WAV file)", () => {
    const wav = new Uint8Array(12);
    wav.set([0x52, 0x49, 0x46, 0x46], 0); // RIFF
    wav.set([0x57, 0x41, 0x56, 0x45], 8); // WAVE
    expect(detectFileType(wav)).toBeNull();
  });

  it("rejects truncated buffers shorter than the signature", () => {
    expect(detectFileType(bytes(0xff, 0xd8))).toBeNull();
    expect(detectFileType(bytes(0x89, 0x50, 0x4e))).toBeNull();
    expect(detectFileType(new Uint8Array(0))).toBeNull();
  });

  it("exposes enough leading bytes for every supported signature", () => {
    expect(SIGNATURE_BYTES).toBeGreaterThanOrEqual(12);
  });
});
