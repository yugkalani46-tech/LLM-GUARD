/**
 * LLM Guard — Cloudflare Workers AI translation microservice (@cf/meta/m2m100-1.2b).
 *
 * Implements the exact SelfHostedModelServiceProvider contract expected by LLM Guard:
 *   - GET  /health    -> liveness (no auth)
 *   - GET  /ready     -> readiness (checks AI binding & auth secret configured)
 *   - GET  /languages -> 100 Meta M2M-100 languages (auth required)
 *   - POST /translate -> {"q","source","target"} -> {"translatedText",...} (auth required)
 *
 * Security controls:
 *   - Constant-time token verification via SHA-256 + crypto.subtle.timingSafeEqual.
 *   - Accepts Authorization: Bearer <token> or X-Translation-Token: <token>.
 *   - Strict streaming request-body byte limit (65536 bytes) and character limit (16384).
 *   - Never logs raw user prompts or translated outputs.
 *   - Explicit JSON errors; fails closed (503) if auth secret or AI binding is missing.
 */

const MODEL_ID = "@cf/meta/m2m100-1.2b";
const MAX_REQUEST_BYTES = 65536;
const MAX_CHARS = 16384;
const MIN_SECRET_LENGTH = 16;

// Full Meta M2M-100 100-language ISO 639-1 / regional codes supported by @cf/meta/m2m100-1.2b.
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
  "fr-ca": "fr",
  "en-us": "en",
  "en-gb": "en",
});

const BASE_HEADERS = Object.freeze({
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
  "Referrer-Policy": "no-referrer",
});

const TEXT_ENCODER = new TextEncoder();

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
  if (level === "error") {
    console.error(payload);
  } else {
    console.log(payload);
  }
}

function normalizeLang(raw) {
  if (typeof raw !== "string") return "";
  const cleaned = raw.trim().toLowerCase().replace(/_/g, "-");
  if (!cleaned) return "";
  if (Object.hasOwn(LANG_ALIASES, cleaned)) return LANG_ALIASES[cleaned];
  if (Object.hasOwn(M2M_LANGUAGES, cleaned)) return cleaned;
  const primary = cleaned.split("-")[0];
  if (Object.hasOwn(LANG_ALIASES, primary)) return LANG_ALIASES[primary];
  return primary;
}

function extractPresentedToken(request) {
  const authHeader = request.headers.get("authorization") || "";
  if (authHeader.toLowerCase().startsWith("bearer ")) {
    return authHeader.slice(7).trim();
  }
  const altHeader = request.headers.get("x-translation-token") || "";
  return altHeader.trim();
}

async function verifyToken(request, env) {
  const expected = typeof env.TRANSLATION_AUTH_TOKEN === "string" ? env.TRANSLATION_AUTH_TOKEN.trim() : "";
  if (expected.length < MIN_SECRET_LENGTH) {
    return { ok: false, status: 503, error: "auth_not_configured" };
  }
  const presented = extractPresentedToken(request);
  if (!presented) {
    return { ok: false, status: 401, error: "unauthorized" };
  }
  // Hash both values to fixed SHA-256 length before constant-time comparison to avoid length leaks.
  const [presentedDigest, expectedDigest] = await Promise.all([
    crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(presented)),
    crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(expected)),
  ]);
  const valid = crypto.subtle.timingSafeEqual(presentedDigest, expectedDigest);
  if (!valid) {
    return { ok: false, status: 401, error: "unauthorized" };
  }
  return { ok: true };
}

async function readBoundedJson(request, maxBytes) {
  const clRaw = request.headers.get("content-length");
  if (clRaw !== null) {
    const cl = Number.parseInt(clRaw, 10);
    if (!Number.isFinite(cl) || cl < 0) {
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
        return jsonResponse(
          { status: "not_ready", ai_binding: hasAi, auth_configured: hasSecret },
          503,
        );
      }
      return jsonResponse({ status: "ready", model: MODEL_ID, provider: "cloudflare_workers_ai" });
    }

    if (method === "GET" && path === "/languages") {
      const auth = await verifyToken(request, env);
      if (!auth.ok) {
        logEvent("error", "auth_rejected", { path, reason: auth.error });
        return jsonResponse({ detail: { error: auth.error } }, auth.status);
      }
      const allCodes = Object.keys(M2M_LANGUAGES);
      const languages = allCodes.map((code) => ({
        code,
        name: M2M_LANGUAGES[code],
        targets: code === "en" ? allCodes.filter((c) => c !== "en") : ["en"],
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
        logEvent("error", "auth_rejected", { path, reason: auth.error });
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
          { detail: { error: "text_too_long", message: `Input exceeds ${MAX_CHARS} characters.` } },
          422,
        );
      }

      const src = normalizeLang(source);
      const tgt = normalizeLang(target || "en");
      if (!src || !Object.hasOwn(M2M_LANGUAGES, src)) {
        return jsonResponse(
          { detail: { error: "unsupported_language", message: `Unsupported source language: ${src || "empty"}` } },
          400,
        );
      }
      if (!tgt || !Object.hasOwn(M2M_LANGUAGES, tgt)) {
        return jsonResponse(
          { detail: { error: "unsupported_language", message: `Unsupported target language: ${tgt || "empty"}` } },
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

      const startMs = Date.now();
      try {
        const result = await env.AI.run(MODEL_ID, {
          text: q,
          source_lang: src,
          target_lang: tgt,
        });
        const translatedText =
          result && typeof result.translated_text === "string" ? result.translated_text : null;
        if (translatedText === null) {
          logEvent("error", "invalid_ai_output", { source: src, target: tgt });
          return jsonResponse({ detail: { error: "translation_invalid_output" } }, 502);
        }
        logEvent("info", "translate_ok", {
          source: src,
          target: tgt,
          in_len: q.length,
          out_len: translatedText.length,
          latency_ms: Date.now() - startMs,
        });
        return jsonResponse({
          translatedText,
          source: src,
          target: tgt,
          model: MODEL_ID,
          finish_reason: "stop",
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const isQuota = /quota|limit|429|neuron|allocation/i.test(msg);
        logEvent("error", isQuota ? "translate_quota_exceeded" : "translate_failed", {
          source: src,
          target: tgt,
          in_len: q.length,
          latency_ms: Date.now() - startMs,
          err_name: err instanceof Error ? err.name : "Error",
        });
        return jsonResponse(
          {
            detail: {
              error: isQuota ? "translation_quota_exceeded" : "translation_inference_failed",
              message: isQuota
                ? "Daily free Workers AI quota reached; resets at 00:00 UTC."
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
