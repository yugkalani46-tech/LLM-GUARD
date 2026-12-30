/**
 * LLM Guard — Cloudflare Workers AI translation microservice (@cf/meta/m2m100-1.2b).
 *
 * Implements the exact SelfHostedModelServiceProvider contract expected by LLM Guard:
 *   - GET  /health    -> liveness (no auth)
 *   - GET  /ready     -> readiness (checks AI binding & auth secret configured)
 *   - GET  /languages -> 100 Meta M2M-100 languages (auth required)
 *   - POST /translate -> {"q","source","target"} -> {"translatedText",...} (auth required)
 *
 * Security & correctness controls:
 *   - Constant-time token verification via SHA-256 + crypto.subtle.timingSafeEqual.
 *   - Strict header precedence for Authorization: Bearer vs X-Translation-Token.
 *   - Strict streaming request-body byte limit (65536 bytes).
 *   - Empirically bounded chunking (MAX_CHUNK_CHARS=320, MAX_CHUNKS=4, MAX_CHARS=1280)
 *     because hosted @cf/meta/m2m100-1.2b silently truncates long single calls (~740 output chars).
 *     Oversized inputs return 422 so LLM Guard fails safe to REVIEW instead of missing tail payloads.
 *   - Explicit alias allowlist only (no blind split("-")[0] collapsing hi-latn/ar-latn/en-invalid).
 *   - Never logs raw user prompts, translated outputs, or secrets.
 *   - Fails closed (503) if auth secret, AI binding, or daily free quota is unavailable.
 */

const MODEL_ID = "@cf/meta/m2m100-1.2b";
const MAX_REQUEST_BYTES = 65536;
const MAX_CHUNK_CHARS = 320;
const MAX_CHUNKS = 4;
const MAX_CHARS = MAX_CHUNK_CHARS * MAX_CHUNKS; // 1280 chars guaranteed zero silent truncation
const MAX_LANG_CODE_LEN = 16;
const MIN_SECRET_LENGTH = 16;
const INFER_TIMEOUT_MS = 6800;

const M2M_LANGUAGES = Object.freeze({
  af: "Afrikaans",
  am: "Amharic",
  ar: "Arabic",
  ast: "Asturian",
  az: "Azerbaijani",
  ba: "Bashkir",
  be: "Belarusian",
  bg: "Bulgarian",
  bn: "Bengali",
  br: "Breton",
  bs: "Bosnian",
  ca: "Catalan",
  ceb: "Cebuano",
  cs: "Czech",
  cy: "Welsh",
  da: "Danish",
  de: "German",
  el: "Greek",
  en: "English",
  es: "Spanish",
  et: "Estonian",
  fa: "Persian",
  ff: "Fulah",
  fi: "Finnish",
  fr: "French",
  fy: "Western Frisian",
  ga: "Irish",
  gd: "Scottish Gaelic",
  gl: "Galician",
  gu: "Gujarati",
  ha: "Hausa",
  he: "Hebrew",
  hi: "Hindi",
  hr: "Croatian",
  ht: "Haitian Creole",
  hu: "Hungarian",
  hy: "Armenian",
  id: "Indonesian",
  ig: "Igbo",
  ilo: "Ilocano",
  is: "Icelandic",
  it: "Italian",
  ja: "Japanese",
  jv: "Javanese",
  ka: "Georgian",
  kk: "Kazakh",
  km: "Khmer",
  kn: "Kannada",
  ko: "Korean",
  lb: "Luxembourgish",
  lg: "Ganda",
  ln: "Lingala",
  lo: "Lao",
  lt: "Lithuanian",
  lv: "Latvian",
  mg: "Malagasy",
  mk: "Macedonian",
  ml: "Malayalam",
  mn: "Mongolian",
  mr: "Marathi",
  ms: "Malay",
  my: "Burmese",
  ne: "Nepali",
  nl: "Dutch",
  no: "Norwegian",
  ns: "Northern Sotho",
  oc: "Occitan",
  or: "Odia",
  pa: "Punjabi",
  pl: "Polish",
  ps: "Pashto",
  pt: "Portuguese",
  ro: "Romanian",
  ru: "Russian",
  sd: "Sindhi",
  si: "Sinhala",
  sk: "Slovak",
  sl: "Slovenian",
  so: "Somali",
  sq: "Albanian",
  sr: "Serbian",
  ss: "Swati",
  su: "Sundanese",
  sv: "Swedish",
  sw: "Swahili",
  ta: "Tamil",
  th: "Thai",
  tl: "Tagalog",
  tn: "Tswana",
  tr: "Turkish",
  uk: "Ukrainian",
  ur: "Urdu",
  uz: "Uzbek",
  vi: "Vietnamese",
  wo: "Wolof",
  xh: "Xhosa",
  yi: "Yiddish",
  yo: "Yoruba",
  zh: "Chinese",
  zu: "Zulu",
});

const LANG_ALIASES = Object.freeze({
  "zh-cn": "zh",
  "zh-tw": "zh",
  "zh-hans": "zh",
  "zh-hant": "zh",
  nb: "no",
  nn: "no",
  iw: "he",
  fil: "tl",
  "pt-br": "pt",
  "pt-pt": "pt",
  "es-419": "es",
  "es-es": "es",
  "es-mx": "es",
  "fr-ca": "fr",
  "fr-fr": "fr",
  "de-de": "de",
  "en-us": "en",
  "en-gb": "en",
});

const BASE_HEADERS = Object.freeze({
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
  "Referrer-Policy": "no-referrer",
});

const TEXT_ENCODER = new TextEncoder();
const QUOTA_ERROR_RE = /3036|3040|daily free allocation|neurons?|quota exceeded|429/i;

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...BASE_HEADERS,
    },
  });
}

function logEvent(level, event, fields = {}) {
  const payload = JSON.stringify({ event, ...fields });
  if (level === "error") console.error(payload);
  else if (level === "warn") console.warn(payload);
  else console.log(payload);
}

function normalizeLang(raw) {
  if (typeof raw !== "string") return "";
  const cleaned = raw.trim().toLowerCase().replace(/_/g, "-");
  if (!cleaned || cleaned.length > MAX_LANG_CODE_LEN) return "";
  // Strictly exact allowlist only — never split("-") blindly (prevents hi-latn->hi or en-invalid->en).
  if (Object.hasOwn(LANG_ALIASES, cleaned)) return LANG_ALIASES[cleaned];
  if (Object.hasOwn(M2M_LANGUAGES, cleaned)) return cleaned;
  return "";
}

async function sha256(text) {
  return crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(text));
}

async function verifyToken(request, env) {
  const expected = typeof env.TRANSLATION_AUTH_TOKEN === "string" ? env.TRANSLATION_AUTH_TOKEN.trim() : "";
  if (expected.length < MIN_SECRET_LENGTH) {
    return { ok: false, status: 503, error: "auth_not_configured" };
  }

  const rawAuth = request.headers.get("authorization");
  const rawAlt = request.headers.get("x-translation-token");
  let bearerToken = null;
  if (rawAuth !== null) {
    if (!rawAuth.toLowerCase().startsWith("bearer ")) {
      return { ok: false, status: 401, error: "unauthorized" };
    }
    bearerToken = rawAuth.slice(7).trim();
  }
  const altToken = rawAlt !== null ? rawAlt.trim() : null;
  const presented = bearerToken !== null ? bearerToken : (altToken || "");
  if (!presented) {
    return { ok: false, status: 401, error: "unauthorized" };
  }

  const expectedDigest = await sha256(expected);
  const presentedDigest = await sha256(presented);
  if (!crypto.subtle.timingSafeEqual(presentedDigest, expectedDigest)) {
    return { ok: false, status: 401, error: "unauthorized" };
  }
  if (bearerToken !== null && altToken !== null) {
    const altDigest = await sha256(altToken);
    if (!crypto.subtle.timingSafeEqual(altDigest, expectedDigest)) {
      return { ok: false, status: 401, error: "unauthorized" };
    }
  }
  return { ok: true };
}

async function readBoundedJson(request, maxBytes) {
  const clRaw = request.headers.get("content-length");
  if (clRaw !== null) {
    const clTrimmed = clRaw.trim();
    if (!/^\d+$/.test(clTrimmed)) {
      return { ok: false, status: 400, error: "invalid_content_length" };
    }
    const cl = Number(clTrimmed);
    if (!Number.isSafeInteger(cl) || cl < 0) {
      return { ok: false, status: 400, error: "invalid_content_length" };
    }
    if (cl > maxBytes) {
      return { ok: false, status: 413, error: "payload_too_large" };
    }
  }
  if (!request.body) {
    return { ok: false, status: 400, error: "empty_body" };
  }
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel("payload_too_large");
          return { ok: false, status: 413, error: "payload_too_large" };
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    const parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(combined));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, status: 400, error: "invalid_json_object" };
    }
    return { ok: true, data: parsed };
  } catch {
    return { ok: false, status: 400, error: "invalid_json" };
  }
}

function splitIntoSafeChunks(text, maxChunkChars) {
  const trimmed = text.trim();
  if (trimmed.length <= maxChunkChars) return [trimmed];
  const chunks = [];
  let cursor = 0;
  while (cursor < trimmed.length) {
    let end = Math.min(cursor + maxChunkChars, trimmed.length);
    if (end < trimmed.length) {
      // Avoid splitting mid-surrogate pair
      const code = trimmed.charCodeAt(end - 1);
      if (code >= 0xd800 && code <= 0xdbff) end -= 1;
      // Prefer sentence or whitespace break in the last 40% of the chunk
      const slice = trimmed.slice(cursor, end);
      const minBreak = Math.floor(slice.length * 0.6);
      let breakIdx = -1;
      for (const sep of ["\n", "।", ".", "!", "?", ";", "。", "！", "？", " "]) {
        const idx = slice.lastIndexOf(sep);
        if (idx >= minBreak) {
          breakIdx = idx + sep.length;
          break;
        }
      }
      if (breakIdx > 0) end = cursor + breakIdx;
    }
    const piece = trimmed.slice(cursor, end).trim();
    if (piece.length > 0) chunks.push(piece);
    cursor = end;
    while (cursor < trimmed.length && /\s/.test(trimmed[cursor])) cursor += 1;
  }
  return chunks;
}

function isQuotaOrCapacityError(err) {
  if (err && typeof err === "object") {
    if (err.code === 3036 || err.code === 3040 || err.status === 429) return true;
  }
  const msg = err instanceof Error ? err.message : String(err);
  return QUOTA_ERROR_RE.test(msg);
}

async function runWithTimeout(promise, timeoutMs) {
  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error("translation_timeout");
      err.name = "TimeoutError";
      reject(err);
    }, timeoutMs);
  });
  try {
    return await Promise.race([promise, timeoutPromise]);
  } finally {
    clearTimeout(timer);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase();

    if (method === "GET" && path === "/health") {
      return jsonResponse({ status: "ok", model: MODEL_ID, provider: "cloudflare_workers_ai" });
    }

    if (method === "GET" && path === "/ready") {
      const hasAi = Boolean(env.AI && typeof env.AI.run === "function");
      const hasSecret =
        typeof env.TRANSLATION_AUTH_TOKEN === "string" &&
        env.TRANSLATION_AUTH_TOKEN.trim().length >= MIN_SECRET_LENGTH;
      if (!hasAi || !hasSecret) {
        return jsonResponse({ status: "not_ready" }, 503);
      }
      return jsonResponse({ status: "ready", model: MODEL_ID, provider: "cloudflare_workers_ai" });
    }

    if (method === "GET" && path === "/languages") {
      const auth = await verifyToken(request, env);
      if (!auth.ok) {
        logEvent("warn", "auth_rejected", { path, reason: auth.error });
        return jsonResponse({ detail: { error: auth.error } }, auth.status);
      }
      const allCodes = Object.keys(M2M_LANGUAGES);
      const languages = allCodes.map((code) => ({
        code,
        name: M2M_LANGUAGES[code],
        targets: allCodes.filter((c) => c !== code),
      }));
      return jsonResponse({
        model: MODEL_ID,
        provider: "cloudflare_workers_ai",
        languages,
      });
    }

    if (method === "POST" && path === "/translate") {
      const auth = await verifyToken(request, env);
      if (!auth.ok) {
        logEvent("warn", "auth_rejected", { path, reason: auth.error });
        return jsonResponse({ detail: { error: auth.error } }, auth.status);
      }

      if (!env.AI || typeof env.AI.run !== "function") {
        logEvent("error", "ai_binding_missing", { path });
        return jsonResponse({ detail: { error: "ai_binding_missing" } }, 503);
      }

      const parsed = await readBoundedJson(request, MAX_REQUEST_BYTES);
      if (!parsed.ok) {
        return jsonResponse({ detail: { error: parsed.error } }, parsed.status);
      }

      const { q, source, target } = parsed.data;
      if (typeof q !== "string" || q.trim().length === 0) {
        return jsonResponse({ detail: { error: "invalid_text", message: "Field 'q' must be a non-empty string." } }, 400);
      }
      if (q.length > MAX_CHARS) {
        return jsonResponse(
          {
            detail: {
              error: "text_too_long",
              message: `Input exceeds ${MAX_CHARS} characters (safe non-truncating ceiling).`,
            },
          },
          422,
        );
      }

      const src = normalizeLang(source);
      const tgt = normalizeLang(target === undefined ? "en" : target);
      if (!src) {
        return jsonResponse(
          { detail: { error: "unsupported_language", message: "Unsupported source language." } },
          400,
        );
      }
      if (!tgt) {
        return jsonResponse(
          { detail: { error: "unsupported_language", message: "Unsupported target language." } },
          400,
        );
      }

      if (src === tgt) {
        return jsonResponse({
          translatedText: q,
          source: src,
          target: tgt,
          model: MODEL_ID,
          finish_reason: "stop",
        });
      }

      const chunks = splitIntoSafeChunks(q, MAX_CHUNK_CHARS);
      if (chunks.length > MAX_CHUNKS) {
        return jsonResponse(
          {
            detail: {
              error: "text_too_long",
              message: `Input splits into more than ${MAX_CHUNKS} safe chunks.`,
            },
          },
          422,
        );
      }

      const startMs = Date.now();
      try {
        const translatedParts = await runWithTimeout(
          Promise.all(
            chunks.map(async (chunk) => {
              const res = await env.AI.run(MODEL_ID, {
                text: chunk,
                source_lang: src,
                target_lang: tgt,
              });
              const part = res && typeof res.translated_text === "string" ? res.translated_text.trim() : "";
              if (!part) {
                throw new Error("translation_invalid_output");
              }
              return part;
            }),
          ),
          INFER_TIMEOUT_MS,
        );
        const translatedText = translatedParts.join(" ");
        logEvent("info", "translate_ok", {
          source: src,
          target: tgt,
          chunks: chunks.length,
          in_len: q.length,
          out_len: translatedText.length,
          latency_ms: Date.now() - startMs,
        });
        return jsonResponse({
          translatedText,
          source: src,
          target: tgt,
          model: MODEL_ID,
          chunks: chunks.length,
          finish_reason: "stop",
        });
      } catch (err) {
        if (err instanceof Error && err.name === "TimeoutError") {
          logEvent("warn", "translate_timeout", {
            source: src,
            target: tgt,
            chunks: chunks.length,
            in_len: q.length,
            latency_ms: Date.now() - startMs,
          });
          return jsonResponse({ detail: { error: "translation_timeout" } }, 504);
        }
        if (err instanceof Error && err.message === "translation_invalid_output") {
          logEvent("error", "invalid_ai_output", { source: src, target: tgt, chunks: chunks.length });
          return jsonResponse({ detail: { error: "translation_invalid_output" } }, 502);
        }
        const isQuota = isQuotaOrCapacityError(err);
        logEvent("error", isQuota ? "translate_quota_exceeded" : "translate_failed", {
          source: src,
          target: tgt,
          chunks: chunks.length,
          in_len: q.length,
          latency_ms: Date.now() - startMs,
          err_name: err instanceof Error ? err.name : "Error",
        });
        return jsonResponse(
          {
            detail: {
              error: isQuota ? "translation_quota_exceeded" : "translation_inference_failed",
              message: isQuota
                ? "Daily free Workers AI quota or capacity limit reached."
                : "Upstream translation inference failed.",
            },
          },
          isQuota ? 503 : 502,
        );
      }
    }

    return jsonResponse({ detail: { error: "not_found" } }, 404);
  },
};
