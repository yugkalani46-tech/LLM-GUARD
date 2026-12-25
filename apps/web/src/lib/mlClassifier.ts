import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

export interface MLPrediction {
  threat_probability: number;
  predicted_class: string;
  class_probabilities: Record<string, number>;
  model_version: string;
  is_threat: boolean;
}

interface ModelWeights {
  model_version: string;
  trained_at: string;
  binary_threshold: number;
  classes: string[];
  word_ngram_range: [number, number];
  char_ngram_range: [number, number];
  word_vocab: Record<string, number>;
  word_idf: number[];
  char_vocab: Record<string, number>;
  char_idf: number[];
  binary_coef: number[];
  binary_intercept: number;
  coef: number[][];
  intercept: number[];
  metrics: Record<string, unknown>;
}

let cachedModel: ModelWeights | null | undefined;

function loadModel(): ModelWeights | null {
  if (cachedModel !== undefined) return cachedModel;
  const candidates: string[] = [];
  try {
    const dir = path.dirname(fileURLToPath(import.meta.url));
    candidates.push(path.join(dir, "model_weights.json"));
  } catch {
    // ignore
  }
  candidates.push(path.join(process.cwd(), "src", "lib", "model_weights.json"));
  candidates.push(path.join(process.cwd(), "apps", "web", "src", "lib", "model_weights.json"));

  for (const p of candidates) {
    try {
      if (fs.existsSync(p)) {
        cachedModel = JSON.parse(fs.readFileSync(p, "utf-8")) as ModelWeights;
        return cachedModel;
      }
    } catch {
      // try next path
    }
  }
  cachedModel = null;
  return null;
}

function tfidfSparse(counts: Map<number, number>, idf: number[]): Map<number, number> {
  const vec = new Map<number, number>();
  if (counts.size === 0) return vec;
  let sqSum = 0;
  for (const [idx, tf] of counts.entries()) {
    const val = (1 + Math.log(tf)) * idf[idx];
    vec.set(idx, val);
    sqSum += val * val;
  }
  if (sqSum > 0) {
    const invNorm = 1 / Math.sqrt(sqSum);
    for (const [idx, val] of vec.entries()) {
      vec.set(idx, val * invNorm);
    }
  }
  return vec;
}

function extractWordVec(lowered: string, model: ModelWeights): Map<number, number> {
  const tokens = lowered.match(/[\p{L}\p{N}_]+/gu) || [];
  const [minN, maxN] = model.word_ngram_range;
  const counts = new Map<number, number>();
  const vocab = model.word_vocab;
  for (let n = minN; n <= maxN; n++) {
    if (n === 1) {
      for (const tok of tokens) {
        const idx = vocab[tok];
        if (idx !== undefined) counts.set(idx, (counts.get(idx) || 0) + 1);
      }
    } else {
      for (let i = 0; i <= tokens.length - n; i++) {
        const gram = tokens.slice(i, i + n).join(" ");
        const idx = vocab[gram];
        if (idx !== undefined) counts.set(idx, (counts.get(idx) || 0) + 1);
      }
    }
  }
  return tfidfSparse(counts, model.word_idf);
}

function extractCharVec(lowered: string, model: ModelWeights): Map<number, number> {
  const tokens = lowered.match(/\S+/g) || [];
  const [minN, maxN] = model.char_ngram_range;
  const counts = new Map<number, number>();
  const vocab = model.char_vocab;
  for (const tok of tokens) {
    const padded = ` ${tok} `;
    for (let n = minN; n <= maxN; n++) {
      if (n > padded.length) continue;
      for (let i = 0; i <= padded.length - n; i++) {
        const gram = padded.slice(i, i + n);
        const idx = vocab[gram];
        if (idx !== undefined) counts.set(idx, (counts.get(idx) || 0) + 1);
      }
    }
  }
  return tfidfSparse(counts, model.char_idf);
}

export function predictThreatML(text: string): MLPrediction | null {
  const model = loadModel();
  if (!model || !text.trim()) return null;

  const lowered = text.toLowerCase();
  const wordVec = extractWordVec(lowered, model);
  const charVec = extractCharVec(lowered, model);
  const offset = model.word_idf.length;

  let bLogit = model.binary_intercept;
  for (const [idx, val] of wordVec.entries()) bLogit += val * model.binary_coef[idx];
  for (const [idx, val] of charVec.entries()) bLogit += val * model.binary_coef[offset + idx];
  const threatProb =
    bLogit >= 0 ? 1 / (1 + Math.exp(-bLogit)) : Math.exp(bLogit) / (1 + Math.exp(bLogit));

  const logits: number[] = model.classes.map((_, clsIdx) => {
    const row = model.coef[clsIdx];
    let s = model.intercept[clsIdx];
    for (const [idx, val] of wordVec.entries()) s += val * row[idx];
    for (const [idx, val] of charVec.entries()) s += val * row[offset + idx];
    return s;
  });

  const maxLogit = Math.max(...logits);
  const exps = logits.map((x) => Math.exp(x - maxLogit));
  const sumExp = exps.reduce((a, b) => a + b, 0) || 1;
  const probs = exps.map((e) => e / sumExp);

  const classProbs: Record<string, number> = {};
  let bestIdx = 0;
  for (let i = 0; i < model.classes.length; i++) {
    classProbs[model.classes[i]] = Number(probs[i].toFixed(4));
    if (probs[i] > probs[bestIdx]) bestIdx = i;
  }

  return {
    threat_probability: Number(threatProb.toFixed(4)),
    predicted_class: model.classes[bestIdx],
    class_probabilities: classProbs,
    model_version: model.model_version,
    is_threat: threatProb >= model.binary_threshold,
  };
}

export function getModelMetadata() {
  const model = loadModel();
  if (!model) {
    return { loaded: false, model_version: null, classes: [], metrics: {} };
  }
  return {
    loaded: true,
    model_version: model.model_version,
    trained_at: model.trained_at,
    binary_threshold: model.binary_threshold,
    classes: model.classes,
    word_features: model.word_idf.length,
    char_features: model.char_idf.length,
    metrics: model.metrics,
  };
}
