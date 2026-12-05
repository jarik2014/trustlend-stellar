"use server";

/**
 * Server Action: Handle KYC document upload
 * Validates the caller, stores the file in Vercel Blob (private), and records
 * the reference on the caller's profile.
 */

import { put } from "@vercel/blob";
import { eq } from "drizzle-orm";
import { getSessionUser } from "@/lib/auth/session";
import { getDb } from "@/lib/db/client";
import { profiles } from "@/lib/db/schema";
import { SIGNATURE_BYTES, detectFileType } from "@/lib/kyc/file-signature";

const MAX_BYTES = 10 * 1024 * 1024; // 10 MB

export async function uploadKYCDocument(formData: FormData): Promise<{
  success: boolean;
  path?: string;
  error?: string;
}> {
  try {
    const user = await getSessionUser();
    if (!user) {
      return { success: false, error: "Not authenticated" };
    }
    const db = getDb();
    if (!db) {
      return { success: false, error: "Database unavailable" };
    }

    const file = formData.get("government_id") as File | null;
    if (!file) {
      return { success: false, error: "No file provided" };
    }
    if (file.size > MAX_BYTES) {
      return { success: false, error: "File too large. Maximum 10MB allowed." };
    }

    // `file.type` is client-supplied (it comes from the file extension on the
    // uploader's machine), so it can never be trusted on its own. Read the
    // header bytes and decide the type — and therefore the stored extension —
    // from the actual content.
    let header: Uint8Array;
    try {
      header = new Uint8Array(await file.slice(0, SIGNATURE_BYTES).arrayBuffer());
    } catch {
      return { success: false, error: "Could not read the uploaded file." };
    }

    const detected = detectFileType(header);
    if (!detected) {
      return {
        success: false,
        error: "Invalid file type. Please upload JPG, PNG, WebP, or PDF.",
      };
    }
    // A mismatch means the declared type was spoofed (e.g. an HTML or SVG
    // payload renamed to .png): reject rather than silently re-labelling.
    if (file.type && file.type !== detected.mime) {
      return {
        success: false,
        error: "File content does not match its declared type.",
      };
    }

    if (!process.env.BLOB_READ_WRITE_TOKEN) {
      return {
        success: false,
        error: "Document storage is not configured yet (BLOB_READ_WRITE_TOKEN missing).",
      };
    }

    // Object key: kyc/{userId}/government_id_{uuid}.{ext}
    // The extension and content type both come from the validated header, and the
    // key uses a CSPRNG UUID — `Math.random()` is predictable and is not a
    // suitable source for storage keys.
    const filepath = `kyc/${user.id}/government_id_${crypto.randomUUID()}.${detected.ext}`;

    const blob = await put(filepath, file, {
      access: "private",
      contentType: detected.mime,
      addRandomSuffix: false,
    });

    await db
      .update(profiles)
      .set({
        governmentIdIpfsHash: blob.pathname,
        governmentIdUrl: blob.url,
        kycStatus: "submitted",
        kycSubmittedAt: new Date(),
      })
      .where(eq(profiles.id, user.id));

    console.log(`[TrustLend] KYC document uploaded for user ${user.id}: ${blob.pathname}`);

    return { success: true, path: blob.pathname };
  } catch (error) {
    console.error("[TrustLend] KYC upload failed:", error);
    return {
      success: false,
      error: error instanceof Error ? error.message : "Upload failed",
    };
  }
}
