import { describe, it, expect, vi, beforeEach } from "vitest";

import { createFakeDb, type FakeDb } from "../helpers/fake-db";

// ── Mock auth (session) ───────────────────────────────────────────────────────
const mockGetSessionUser = vi.fn();
vi.mock("@/lib/auth/session", () => ({
  getSessionUser: () => mockGetSessionUser(),
}));

// ── Mock database ─────────────────────────────────────────────────────────────
const fakeDb: FakeDb = createFakeDb();
vi.mock("@/lib/db/client", () => ({
  getDb: () => fakeDb,
}));

// ── Mock Blob storage ─────────────────────────────────────────────────────────
const mockPut = vi.fn();
vi.mock("@vercel/blob", () => ({
  put: (...args: unknown[]) => mockPut(...args),
}));

import { uploadKYCDocument } from "@/app/actions/kyc-upload";

const PNG_BYTES = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00]);
const JPEG_BYTES = Uint8Array.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46]);
const PDF_BYTES = new TextEncoder().encode("%PDF-1.7\n%âãÏÓ");

function formWith(bytes: Uint8Array, name: string, type: string): FormData {
  const form = new FormData();
  form.set("government_id", new File([bytes], name, { type }));
  return form;
}

beforeEach(() => {
  vi.clearAllMocks();
  fakeDb.reset();
  mockGetSessionUser.mockResolvedValue({ id: "user-1", email: "a@b.com" });
  process.env.BLOB_READ_WRITE_TOKEN = "blob-token";
  mockPut.mockResolvedValue({
    pathname: "kyc/user-1/government_id.png",
    url: "https://blob.example/kyc/user-1/government_id.png",
  });
});

describe("uploadKYCDocument — magic-byte validation", () => {
  it("rejects a file whose bytes are not a supported document, whatever the extension says", async () => {
    const html = new TextEncoder().encode("<!DOCTYPE html><script>alert(1)</script>");

    const result = await uploadKYCDocument(formWith(html, "passport.png", "image/png"));

    expect(result.success).toBe(false);
    expect(result.error).toContain("Invalid file type");
    expect(mockPut).not.toHaveBeenCalled();
  });

  it("rejects a spoofed declared type when the real bytes disagree", async () => {
    // JPEG bytes uploaded as .png — the declared MIME came from the extension.
    const result = await uploadKYCDocument(formWith(JPEG_BYTES, "id.png", "image/png"));

    expect(result.success).toBe(false);
    expect(result.error).toBe("File content does not match its declared type.");
    expect(mockPut).not.toHaveBeenCalled();
  });

  it("stores a genuine PNG under a UUID key with an extension taken from the bytes", async () => {
    const result = await uploadKYCDocument(formWith(PNG_BYTES, "whatever.html", "image/png"));

    expect(result.success).toBe(true);
    expect(mockPut).toHaveBeenCalledTimes(1);

    const [pathname, , options] = mockPut.mock.calls[0] as [string, File, Record<string, unknown>];
    // Key: kyc/{userId}/government_id_{uuid}.{ext} — never derived from file.name.
    expect(pathname).toMatch(
      /^kyc\/user-1\/government_id_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.png$/,
    );
    expect(pathname).not.toContain("whatever");
    expect(options).toMatchObject({ access: "private", contentType: "image/png" });
  });

  it("uses the detected type for PDFs even when the declared type is absent", async () => {
    const form = new FormData();
    form.set("government_id", new File([PDF_BYTES], "scan", { type: "" }));

    const result = await uploadKYCDocument(form);

    expect(result.success).toBe(true);
    const [pathname, , options] = mockPut.mock.calls[0] as [string, File, Record<string, unknown>];
    expect(pathname.endsWith(".pdf")).toBe(true);
    expect(options).toMatchObject({ contentType: "application/pdf" });
  });

  it("generates a different key for each upload", async () => {
    await uploadKYCDocument(formWith(PNG_BYTES, "a.png", "image/png"));
    await uploadKYCDocument(formWith(PNG_BYTES, "a.png", "image/png"));

    const first = (mockPut.mock.calls[0] as [string])[0];
    const second = (mockPut.mock.calls[1] as [string])[0];
    expect(first).not.toBe(second);
  });

  it("rejects files above the size limit before touching storage", async () => {
    const big = new Uint8Array(10 * 1024 * 1024 + 1);
    big.set(PNG_BYTES);

    const result = await uploadKYCDocument(formWith(big, "big.png", "image/png"));

    expect(result.success).toBe(false);
    expect(result.error).toContain("File too large");
    expect(mockPut).not.toHaveBeenCalled();
  });

  it("refuses anonymous callers", async () => {
    mockGetSessionUser.mockResolvedValue(null);

    const result = await uploadKYCDocument(formWith(PNG_BYTES, "a.png", "image/png"));

    expect(result.success).toBe(false);
    expect(result.error).toBe("Not authenticated");
    expect(mockPut).not.toHaveBeenCalled();
  });
});
