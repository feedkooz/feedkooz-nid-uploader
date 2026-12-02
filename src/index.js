import { createRemoteJWKSet, jwtVerify } from "jose";

const GOOGLE_CERTS_URL =
  "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";

const MAX_FILE_BYTES = 102400; // 100 KB

const jwksCache = new Map();

function getJwks(projectId) {
  if (!jwksCache.has(projectId)) {
    jwksCache.set(projectId, createRemoteJWKSet(new URL(GOOGLE_CERTS_URL)));
  }
  return jwksCache.get(projectId);
}

function getCorsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const allowedList = String(env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const isAllowed = allowedList.includes(origin);
  const headers = {
    "Vary": "Origin",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "86400"
  };

  if (isAllowed) {
    headers["Access-Control-Allow-Origin"] = origin;
  }

  return headers;
}

function jsonResponse(body, status, corsHeaders) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...corsHeaders
    }
  });
}

async function verifyFirebaseIdToken(authHeader, projectId) {
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    throw new Error("Missing or malformed Authorization header.");
  }

  const token = authHeader.slice(7).trim();
  if (!token) {
    throw new Error("Empty bearer token.");
  }

  if (!projectId) {
    throw new Error("Firebase project ID is not configured.");
  }

  const JWKS = getJwks(projectId);
  const issuer = `https://securetoken.google.com/${projectId}`;

  const { payload } = await jwtVerify(token, JWKS, {
    audience: projectId,
    issuer
  });

  const uid = typeof payload.sub === "string" ? payload.sub.trim() : "";
  if (!uid || uid.length > 128) {
    throw new Error("Invalid subject UID in token.");
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.auth_time !== "number" || payload.auth_time > nowSec + 60) {
    throw new Error("Invalid auth_time claim.");
  }

  return { uid, payload };
}

function hasValidJpegSignature(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 4) {
    return false;
  }
  const startsWithJpeg = bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  const endsWithEoi = bytes[bytes.length - 2] === 0xff && bytes[bytes.length - 1] === 0xd9;
  return startsWithJpeg && endsWithEoi;
}

function sanitizeBaseFilename(originalName, fallbackBase) {
  let base = String(originalName || fallbackBase || "document");
  base = base.replace(/\\/g, "/").split("/").pop() || fallbackBase;
  base = base.replace(/\.[^.]+$/, "");
  base = base.replace(/[^a-zA-Z0-9_-]/g, "_").replace(/_+/g, "_").replace(/^[_-]+|[_-]+$/g, "");
  if (!base) {
    base = fallbackBase;
  }
  return `${base.slice(0, 48)}.jpg`;
}

async function generateUniqueR2Key(bucket, sanitizedFilename) {
  const timestamp = Date.now();
  let candidate = `IDENTITY/${timestamp}-${sanitizedFilename}`;
  const existing = await bucket.head(candidate);
  if (!existing) {
    return candidate;
  }

  for (let attempt = 1; attempt <= 10; attempt++) {
    const randSuffix = crypto.randomUUID().slice(0, 8);
    const retryKey = `IDENTITY/${timestamp}-${randSuffix}-${sanitizedFilename}`;
    const collision = await bucket.head(retryKey);
    if (!collision) {
      return retryKey;
    }
  }

  throw new Error("Unable to allocate unique object key.");
}

async function cleanupUploadedObjects(bucket, keys) {
  for (const key of keys) {
    if (!key) continue;
    try {
      await bucket.delete(key);
    } catch {
      // Best-effort cleanup
    }
  }
}

// Firestore থেকে একটা ডকুমেন্ট আনা
async function getFirestoreDoc(env, idToken, collection, docId) {
  const projectId = env.FIREBASE_PROJECT_ID;
  const docUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/(default)/documents/${collection}/${encodeURIComponent(docId)}`;
  const res = await fetch(docUrl, {
    method: "GET",
    headers: { Authorization: `Bearer ${idToken}` }
  });
  if (res.status === 404) return null;
  if (!res.ok) return null;
  const json = await res.json();
  return json.fields || {};
}

// Admin / Owner কিনা চেক - users কালেকশন থেকে
async function isAdminOrOwner(env, idToken, uid) {
  const fields = await getFirestoreDoc(env, idToken, "users", uid);
  if (!fields) return false;
  const role = fields.role?.stringValue || "";
  return role === "admin" || role === "owner";
}

async function checkEligibilityAndReserve(env, uid, idToken, frontKey, backKey) {
  const projectId = env.FIREBASE_PROJECT_ID;
  const docUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
    projectId
  )}/databases/(default)/documents/informations/${encodeURIComponent(uid)}`;

  const getRes = await fetch(docUrl, {
    method: "GET",
    headers: {
      Authorization: `Bearer ${idToken}`
    }
  });

  if (getRes.status === 404) {
    const createRes = await fetch(
      `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
        projectId
      )}/databases/(default)/documents/informations?documentId=${encodeURIComponent(uid)}`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${idToken}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          fields: {
            nidUploadInProgress: { booleanValue: true },
            nidReservedFront: { stringValue: frontKey },
            nidReservedBack: { stringValue: backKey }
          }
        })
      }
    );

    if (createRes.status === 409) {
      return { eligible: false, reason: "A submission is already in progress or completed." };
    }

    if (!createRes.ok) {
      throw new Error(`Failed to reserve submission state (${createRes.status}).`);
    }

    return { eligible: true, existed: false };
  }

  if (!getRes.ok) {
    throw new Error(`Unable to verify submission eligibility (${getRes.status}).`);
  }

  const docJson = await getRes.json();
  const fields = docJson.fields || {};

  if (fields.nidFront?.stringValue || fields.nidBack?.stringValue) {
    return { eligible: false, reason: "Identity documents have already been submitted." };
  }

  if (fields.nidUploadInProgress?.booleanValue === true) {
    return { eligible: false, reason: "An identity document upload is already in progress." };
  }

  const patchRes = await fetch(
    `${docUrl}?updateMask.fieldPaths=nidUploadInProgress&updateMask.fieldPaths=nidReservedFront&updateMask.fieldPaths=nidReservedBack`,
    {
      method: "PATCH",
      headers: {
        Authorization: `Bearer ${idToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        fields: {
          nidUploadInProgress: { booleanValue: true },
          nidReservedFront: { stringValue: frontKey },
          nidReservedBack: { stringValue: backKey }
        }
      })
    }
  );

  if (!patchRes.ok) {
    throw new Error(`Failed to lock submission state (${patchRes.status}).`);
  }

  return { eligible: true, existed: true };
}

async function finalizeOrReleaseReservation(env, uid, idToken, success, frontKey, backKey) {
  const projectId = env.FIREBASE_PROJECT_ID;
  const docUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
    projectId
  )}/databases/(default)/documents/informations/${encodeURIComponent(uid)}`;

  if (success) {
    await fetch(
      `${docUrl}?updateMask.fieldPaths=nidFront&updateMask.fieldPaths=nidBack&updateMask.fieldPaths=nidUploadInProgress`,
      {
        method: "PATCH",
        headers: {
          Authorization: `Bearer ${idToken}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          fields: {
            nidFront: { stringValue: frontKey },
            nidBack: { stringValue: backKey },
            nidUploadInProgress: { booleanValue: false }
          }
        })
      }
    );
  } else {
    await fetch(`${docUrl}?updateMask.fieldPaths=nidUploadInProgress`, {
      method: "PATCH",
      headers: {
        Authorization: `Bearer ${idToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        fields: {
          nidUploadInProgress: { booleanValue: false }
        }
      })
    });
  }
}

// ============ VIEW HANDLER ============
async function handleView(request, env, corsHeaders) {
  const url = new URL(request.url);
  const key = url.searchParams.get("key") || "";
  const targetUid = url.searchParams.get("uid") || "";

  if (!key.startsWith("IDENTITY/") || key.includes("..")) {
    return jsonResponse({ success: false, error: "Invalid key." }, 400, corsHeaders);
  }

  let authResult;
  try {
    authResult = await verifyFirebaseIdToken(request.headers.get("Authorization"), env.FIREBASE_PROJECT_ID);
  } catch {
    return jsonResponse({ success: false, error: "Unauthorized." }, 401, corsHeaders);
  }

  const requesterUid = authResult.uid;
  const bearerToken = request.headers.get("Authorization").slice(7).trim();
  const ownerUid = targetUid || requesterUid;

  // অন্যেরটা দেখতে চাইলে Admin/Owner হইতে হইবো
  if (ownerUid !== requesterUid) {
    const allowed = await isAdminOrOwner(env, bearerToken, requesterUid);
    if (!allowed) {
      return jsonResponse({ success: false, error: "Forbidden." }, 403, corsHeaders);
    }
  }

  // informations থেকে চেক - এই key টা আসলেই এই ইউজারের কিনা
  const fields = await getFirestoreDoc(env, bearerToken, "informations", ownerUid);
  if (!fields) {
    return jsonResponse({ success: false, error: "Not found." }, 404, corsHeaders);
  }

  const front = fields.nidFront?.stringValue || "";
  const back = fields.nidBack?.stringValue || "";
  const reservedFront = fields.nidReservedFront?.stringValue || "";
  const reservedBack = fields.nidReservedBack?.stringValue || "";

  if (key !== front && key !== back && key !== reservedFront && key !== reservedBack) {
    return jsonResponse({ success: false, error: "Forbidden." }, 403, corsHeaders);
  }

  const object = await env.IDENTITY_BUCKET.get(key);
  if (!object) {
    return jsonResponse({ success: false, error: "File not found." }, 404, corsHeaders);
  }

  return new Response(object.body, {
    headers: {
      "Content-Type": "image/jpeg",
      "Cache-Control": "private, no-store",
      ...corsHeaders
    }
  });
}

export default {
  async fetch(request, env) {
    const corsHeaders = getCorsHeaders(request, env);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    const url = new URL(request.url);

    // ---- VIEW ----
    if (request.method === "GET" && url.pathname === "/view") {
      if (!env.IDENTITY_BUCKET) {
        return jsonResponse({ success: false, error: "Storage binding unavailable." }, 500, corsHeaders);
      }
      return handleView(request, env, corsHeaders);
    }

    // ---- UPLOAD ----
    if (request.method !== "POST" || url.pathname !== "/upload") {
      return jsonResponse({ success: false, error: "Not found." }, 404, corsHeaders);
    }

    if (!env.IDENTITY_BUCKET) {
      return jsonResponse({ success: false, error: "Storage binding unavailable." }, 500, corsHeaders);
    }

    let authResult;
    try {
      authResult = await verifyFirebaseIdToken(request.headers.get("Authorization"), env.FIREBASE_PROJECT_ID);
    } catch (err) {
      return jsonResponse({ success: false, error: "Unauthorized: Invalid or expired token." }, 401, corsHeaders);
    }

    const authenticatedUid = authResult.uid;
    const bearerToken = request.headers.get("Authorization").slice(7).trim();

    let formData;
    try {
      formData = await request.formData();
    } catch {
      return jsonResponse({ success: false, error: "Invalid multipart form data." }, 400, corsHeaders);
    }

    const fileEntries = [];
    for (const [key, value] of formData.entries()) {
      if (value && typeof value === "object" && typeof value.arrayBuffer === "function") {
        fileEntries.push({ fieldName: key, file: value });
      }
    }

    if (fileEntries.length !== 2) {
      return jsonResponse(
        { success: false, error: "Exactly two images (front and back) must be submitted." },
        400,
        corsHeaders
      );
    }

    const frontEntry = fileEntries.find((e) => e.fieldName === "front");
    const backEntry = fileEntries.find((e) => e.fieldName === "back");

    if (!frontEntry || !backEntry) {
      return jsonResponse(
        { success: false, error: "Both 'front' and 'back' image fields are required." },
        400,
        corsHeaders
      );
    }

    const validatedFiles = [];
    for (const entry of [
      { ...frontEntry, fallback: "front" },
      { ...backEntry, fallback: "back" }
    ]) {
      const f = entry.file;
      if (f.type !== "image/jpeg") {
        return jsonResponse(
          { success: false, error: `Invalid MIME type for ${entry.fieldName}. Only image/jpeg is allowed.` },
          400,
          corsHeaders
        );
      }

      if (f.size <= 0 || f.size > MAX_FILE_BYTES) {
        return jsonResponse(
          { success: false, error: `File size for ${entry.fieldName} must be between 1 byte and 102400 bytes.` },
          400,
          corsHeaders
        );
      }

      const buffer = await f.arrayBuffer();
      const bytes = new Uint8Array(buffer);

      if (bytes.byteLength > MAX_FILE_BYTES || !hasValidJpegSignature(bytes)) {
        return jsonResponse(
          { success: false, error: `Invalid JPEG data for ${entry.fieldName}.` },
          400,
          corsHeaders
        );
      }

      const safeFilename = sanitizeBaseFilename(f.name, entry.fallback);
      validatedFiles.push({
        fieldName: entry.fieldName,
        bytes,
        safeFilename
      });
    }

    let frontKey = "";
    let backKey = "";
    const uploadedKeys = [];

    try {
      frontKey = await generateUniqueR2Key(env.IDENTITY_BUCKET, validatedFiles[0].safeFilename);
      backKey = await generateUniqueR2Key(env.IDENTITY_BUCKET, validatedFiles[1].safeFilename);

      const eligibility = await checkEligibilityAndReserve(env, authenticatedUid, bearerToken, frontKey, backKey);
      if (!eligibility.eligible) {
        return jsonResponse({ success: false, error: eligibility.reason }, 409, corsHeaders);
      }

      await env.IDENTITY_BUCKET.put(frontKey, validatedFiles[0].bytes, {
        httpMetadata: { contentType: "image/jpeg" },
        customMetadata: {
          uid: authenticatedUid,
          side: "front"
        }
      });
      uploadedKeys.push(frontKey);

      await env.IDENTITY_BUCKET.put(backKey, validatedFiles[1].bytes, {
        httpMetadata: { contentType: "image/jpeg" },
        customMetadata: {
          uid: authenticatedUid,
          side: "back"
        }
      });
      uploadedKeys.push(backKey);

      await finalizeOrReleaseReservation(env, authenticatedUid, bearerToken, true, frontKey, backKey);

      return jsonResponse(
        {
          success: true,
          front: { key: frontKey },
          back: { key: backKey }
        },
        200,
        corsHeaders
      );
    } catch (err) {
      await cleanupUploadedObjects(env.IDENTITY_BUCKET, uploadedKeys);
      try {
        await finalizeOrReleaseReservation(env, authenticatedUid, bearerToken, false, frontKey, backKey);
      } catch {
        // Ignore cleanup release error
      }
      return jsonResponse(
        { success: false, error: err.message || "Identity document upload failed." },
        500,
        corsHeaders
      );
    }
  }
};
