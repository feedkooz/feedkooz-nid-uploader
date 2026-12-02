const MAX_FILE_BYTES = 102400; // 100 KB strictly
const GOOGLE_JWKS_URL = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";
const JWKS_CACHE_TTL_MS = 3600 * 1000;

let cachedJwks = null;
let cachedJwksExpiresAt = 0;

function base64UrlDecode(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(str.length / 4) * 4, "=");
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function base64UrlToJson(segment) {
  const bytes = base64UrlDecode(segment);
  const text = new TextDecoder().decode(bytes);
  return JSON.parse(text);
}

async function getGoogleSigningKeys() {
  const now = Date.now();
  if (cachedJwks && now < cachedJwksExpiresAt) {
    return cachedJwks;
  }

  const res = await fetch(GOOGLE_JWKS_URL, {
    cf: { cacheTtl: 3600, cacheEverything: true }
  });
  if (!res.ok) {
    throw new Error("JWKS_FETCH_FAILED");
  }
  const data = await res.json();
  if (!Array.isArray(data.keys) || data.keys.length === 0) {
    throw new Error("JWKS_EMPTY");
  }

  const map = new Map();
  for (const jwk of data.keys) {
    if (jwk.kid) {
      map.set(jwk.kid, jwk);
    }
  }
  cachedJwks = map;
  cachedJwksExpiresAt = now + JWKS_CACHE_TTL_MS;
  return map;
}

/**
 * Cryptographically verifies a Firebase ID Token (RS256 signature, iss, aud, sub, exp, iat).
 */
async function verifyFirebaseIdToken(idToken, expectedProjectId) {
  if (!idToken || typeof idToken !== "string") {
    throw new Error("MISSING_TOKEN");
  }
  if (!expectedProjectId || typeof expectedProjectId !== "string") {
    throw new Error("SERVER_CONFIG_ERROR");
  }

  const parts = idToken.split(".");
  if (parts.length !== 3) {
    throw new Error("MALFORMED_JWT");
  }

  const [headerB64, payloadB64, signatureB64] = parts;
  const header = base64UrlToJson(headerB64);
  const payload = base64UrlToJson(payloadB64);

  if (header.alg !== "RS256" || !header.kid) {
    throw new Error("INVALID_JWT_HEADER");
  }

  const keysMap = await getGoogleSigningKeys();
  const jwk = keysMap.get(header.kid);
  if (!jwk) {
    // Force refresh once in case Google rotated keys
    cachedJwksExpiresAt = 0;
    const refreshed = await getGoogleSigningKeys();
    const retryJwk = refreshed.get(header.kid);
    if (!retryJwk) {
      throw new Error("UNKNOWN_KID");
    }
    return await verifySignatureAndClaims(headerB64, payloadB64, signatureB64, payload, retryJwk, expectedProjectId);
  }

  return await verifySignatureAndClaims(headerB64, payloadB64, signatureB64, payload, jwk, expectedProjectId);
}

async function verifySignatureAndClaims(headerB64, payloadB64, signatureB64, payload, jwk, expectedProjectId) {
  const cryptoKey = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: { name: "SHA-256" } },
    false,
    ["verify"]
  );

  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const signatureBytes = base64UrlDecode(signatureB64);

  const isValidSig = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    cryptoKey,
    signatureBytes,
    signingInput
  );

  if (!isValidSig) {
    throw new Error("INVALID_SIGNATURE");
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const expectedIssuer = `https://securetoken.google.com/${expectedProjectId}`;

  if (payload.iss !== expectedIssuer) {
    throw new Error("INVALID_ISSUER");
  }
  if (payload.aud !== expectedProjectId) {
    throw new Error("INVALID_AUDIENCE");
  }
  if (typeof payload.exp !== "number" || payload.exp <= nowSec) {
    throw new Error("TOKEN_EXPIRED");
  }
  if (typeof payload.iat !== "number" || payload.iat > nowSec + 60) {
    throw new Error("INVALID_IAT");
  }
  if (typeof payload.sub !== "string" || payload.sub.trim().length === 0) {
    throw new Error("MISSING_SUBJECT");
  }
  if (payload.firebase?.sign_in_provider === "anonymous") {
    throw new Error("ANONYMOUS_NOT_ALLOWED");
  }

  return payload.sub.trim();
}

function getCorsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const allowedList = String(env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  if (origin && allowedList.includes(origin)) {
    return {
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
      "Access-Control-Max-Age": "86400",
      "Vary": "Origin"
    };
  }
  return null;
}

function jsonResponse(body, status, corsHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...corsHeaders
    }
  });
}

/**
 * Validates JPEG magic bytes (FF D8 FF), non-empty content, and <= 102400 bytes.
 */
async function validateJpegFile(file) {
  if (!file || typeof file !== "object" || typeof file.arrayBuffer !== "function") {
    throw new Error("MISSING_FILE");
  }
  if (file.type !== "image/jpeg") {
    throw new Error("INVALID_MIME");
  }
  if (file.size <= 0 || file.size > MAX_FILE_BYTES) {
    throw new Error("INVALID_SIZE");
  }

  const buffer = await file.arrayBuffer();
  if (buffer.byteLength <= 0 || buffer.byteLength > MAX_FILE_BYTES) {
    throw new Error("INVALID_SIZE");
  }

  const bytes = new Uint8Array(buffer);
  // JPEG SOI marker: FF D8 FF
  if (bytes.length < 4 || bytes[0] !== 0xFF || bytes[1] !== 0xD8 || bytes[2] !== 0xFF) {
    throw new Error("INVALID_JPEG_SIGNATURE");
  }

  return bytes;
}

/**
 * Sanitizes filename, strips path traversal and unsafe chars, enforces .jpg,
 * and prefixes with server-side millisecond timestamp.
 */
function buildServerFilename(originalName, timestampMs) {
  const raw = String(originalName || "document.jpg");
  const leafName = raw.split(/[\\/]/).pop() || "document";
  const withoutExt = leafName.replace(/\.[^/.]+$/, "");
  const safeBase = withoutExt
    .replace(/[^a-zA-Z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);

  const finalBase = safeBase || "document";
  return `${timestampMs}-${finalBase}.jpg`;
}

async function hasExistingIdentityObjects(bucket, uid) {
  const prefix = `IDENTITY/${uid}/`;
  const listed = await bucket.list({ prefix, limit: 10 });
  const objects = listed.objects || [];
  return objects.some((obj) => !obj.key.endsWith("/.lock"));
}

async function cleanupKeys(bucket, keys) {
  for (const key of keys) {
    try {
      await bucket.delete(key);
    } catch {
      // Best-effort cleanup
    }
  }
}

export default {
  async fetch(request, env) {
    const corsHeaders = getCorsHeaders(request, env);

    if (request.method === "OPTIONS") {
      if (!corsHeaders) {
        return new Response(null, { status: 403 });
      }
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (!corsHeaders) {
      return jsonResponse({ success: false, error: "Origin not allowed." }, 403);
    }

    const url = new URL(request.url);
    if (request.method !== "POST" || url.pathname !== "/upload") {
      return jsonResponse({ success: false, error: "Endpoint not found." }, 404, corsHeaders);
    }

    if (!env.IDENTITY_BUCKET) {
      return jsonResponse({ success: false, error: "Storage binding unavailable." }, 500, corsHeaders);
    }

    // 1. Authenticate user via Firebase ID token
    const authHeader = request.headers.get("Authorization") || "";
    const match = authHeader.match(/^Bearer\s+(.+)$/i);
    if (!match) {
      return jsonResponse({ success: false, error: "Authentication required." }, 401, corsHeaders);
    }

    let uid;
    try {
      uid = await verifyFirebaseIdToken(match[1].trim(), env.FIREBASE_PROJECT_ID);
    } catch (authErr) {
      return jsonResponse({ success: false, error: "Invalid or expired authentication token." }, 401, corsHeaders);
    }

    // 2. Parse and validate multipart form data with strictly two images
    let formData;
    try {
      formData = await request.formData();
    } catch {
      return jsonResponse({ success: false, error: "Invalid multipart request." }, 400, corsHeaders);
    }

    const frontFile = formData.get("front");
    const backFile = formData.get("back");
    const allEntries = Array.from(formData.entries());
    const fileEntries = allEntries.filter(([, val]) => val && typeof val === "object" && typeof val.arrayBuffer === "function");

    if (fileEntries.length !== 2 || !frontFile || !backFile) {
      return jsonResponse({ success: false, error: "Exactly two images (front and back) are required." }, 400, corsHeaders);
    }

    let frontBytes;
    let backBytes;
    try {
      frontBytes = await validateJpegFile(frontFile);
      backBytes = await validateJpegFile(backFile);
    } catch (valErr) {
      const codeMap = {
        INVALID_MIME: "Both files must be JPEG images.",
        INVALID_SIZE: "Each JPEG image must be between 1 byte and 102400 bytes.",
        INVALID_JPEG_SIGNATURE: "One or both files do not contain a valid JPEG signature."
      };
      return jsonResponse(
        { success: false, error: codeMap[valErr.message] || "Image validation failed." },
        400,
        corsHeaders
      );
    }

    // 3. Atomic reservation & duplicate submission protection in R2
    const lockKey = `IDENTITY/${uid}/.lock`;
    const reserved = await env.IDENTITY_BUCKET.put(
      lockKey,
      JSON.stringify({ reservedAt: Date.now() }),
      { onlyIf: { etagDoesNotMatch: "*" } }
    );

    if (!reserved) {
      return jsonResponse(
        { success: false, error: "A submission is already in progress or has already been completed." },
        409,
        corsHeaders
      );
    }

    const uploadedKeys = [];
    try {
      const alreadyExists = await hasExistingIdentityObjects(env.IDENTITY_BUCKET, uid);
      if (alreadyExists) {
        await cleanupKeys(env.IDENTITY_BUCKET, [lockKey]);
        return jsonResponse(
          { success: false, error: "Identity documents have already been submitted for this account." },
          409,
          corsHeaders
        );
      }

      const nowMs = Date.now();
      const frontFilename = buildServerFilename(frontFile.name, nowMs);
      const backFilename = buildServerFilename(backFile.name, nowMs + 1);

      const frontKey = `IDENTITY/${uid}/${frontFilename}`;
      const backKey = `IDENTITY/${uid}/${backFilename}`;

      const frontPut = await env.IDENTITY_BUCKET.put(frontKey, frontBytes, {
        httpMetadata: { contentType: "image/jpeg" },
        onlyIf: { etagDoesNotMatch: "*" }
      });
      if (!frontPut) {
        throw new Error("FRONT_EXISTS");
      }
      uploadedKeys.push(frontKey);

      const backPut = await env.IDENTITY_BUCKET.put(backKey, backBytes, {
        httpMetadata: { contentType: "image/jpeg" },
        onlyIf: { etagDoesNotMatch: "*" }
      });
      if (!backPut) {
        throw new Error("BACK_EXISTS");
      }
      uploadedKeys.push(backKey);

      // Release temporary lock object once both objects are safely stored
      await cleanupKeys(env.IDENTITY_BUCKET, [lockKey]);

      return jsonResponse(
  {
    success: true,
    nidFront: frontKey,  
    nidBack: backKey
  },
  200,
  corsHeaders
);
    } catch (uploadErr) {
      // Clean up partial uploads and lock so recovery is possible without duplicate submissions
      await cleanupKeys(env.IDENTITY_BUCKET, [...uploadedKeys, lockKey]);
      return jsonResponse(
        { success: false, error: "Failed to store identity documents securely. Please try again." },
        500,
        corsHeaders
      );
    }
  }
};
