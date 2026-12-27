export type Decision = "ALLOW" | "SANITIZE" | "REVIEW" | "BLOCK";

export interface InspectionResponse {
  decision: Decision;
  category: string;
  severity: "low" | "medium" | "high" | "critical";
  risk_score: number;
  sanitized_text: string | null;
  event_id: string;
  engine_version: string;
  latency_ms: number;
  request_id: string;
}

export interface ChatMessage {
  role: "system" | "developer" | "user" | "assistant" | "tool";
  content: string | null;
  name?: string;
  tool_calls?: Record<string, unknown>[];
  tool_call_id?: string;
}

export class LLMGuardError extends Error {
  statusCode: number;
  code: string;
  requestId?: string;

  constructor(statusCode: number, code: string, message: string, requestId?: string) {
    super(`[${statusCode} ${code}] ${message}`);
    this.statusCode = statusCode;
    this.code = code;
    this.requestId = requestId;
  }
}

export interface LLMGuardClientOptions {
  baseUrl: string;
  apiKey?: string;
  bearerToken?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export class LLMGuardClient {
  private baseUrl: string;
  private headers: Record<string, string>;
  private timeoutMs: number;
  private fetchImpl: typeof fetch;

  constructor(opts: LLMGuardClientOptions) {
    this.baseUrl = opts.baseUrl.replace(/\/$/, "");
    this.headers = { "Content-Type": "application/json" };
    if (opts.apiKey) this.headers["X-API-Key"] = opts.apiKey;
    else if (opts.bearerToken) this.headers["Authorization"] = `Bearer ${opts.bearerToken}`;
    this.timeoutMs = opts.timeoutMs ?? 20000;
    this.fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  }

  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const resp = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method,
      headers: this.headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      redirect: "error",
      signal: typeof AbortSignal !== "undefined" && "timeout" in AbortSignal
        ? AbortSignal.timeout(this.timeoutMs)
        : undefined,
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok && resp.status !== 202) {
      const err = (data as { error?: { code?: string; message?: string }; request_id?: string }).error;
      throw new LLMGuardError(
        resp.status,
        err?.code || `http_${resp.status}`,
        err?.message || resp.statusText,
        (data as { request_id?: string }).request_id
      );
    }
    return data as T;
  }

  engineStatus() {
    return this.request<Record<string, unknown>>("GET", "/v1/engine/status");
  }

  inspectInput(text: string, policyId?: string) {
    return this.request<InspectionResponse>("POST", "/v1/inspect/input", {
      text,
      ...(policyId ? { policy_id: policyId } : {}),
    });
  }

  inspectOutput(text: string, policyId?: string) {
    return this.request<InspectionResponse>("POST", "/v1/inspect/output", {
      text,
      ...(policyId ? { policy_id: policyId } : {}),
    });
  }

  guardChat(params: {
    prompt: string;
    systemPrompt?: string;
    policyId?: string;
    providerCredentialId?: string;
    model?: string;
  }) {
    return this.request<Record<string, unknown>>("POST", "/v1/guard/chat", {
      prompt: params.prompt,
      ...(params.systemPrompt ? { system_prompt: params.systemPrompt } : {}),
      ...(params.policyId ? { policy_id: params.policyId } : {}),
      ...(params.providerCredentialId ? { provider_credential_id: params.providerCredentialId } : {}),
      ...(params.model ? { model: params.model } : {}),
    });
  }

  chatCompletions(params: {
    messages: ChatMessage[];
    model?: string;
    temperature?: number;
    maxTokens?: number;
    tools?: Record<string, unknown>[];
    toolChoice?: string | Record<string, unknown>;
    policyId?: string;
    providerCredentialId?: string;
    blockStatusMode?: "refusal_message" | "http_403";
  }) {
    return this.request<Record<string, unknown>>("POST", "/v1/chat/completions", {
      messages: params.messages,
      ...(params.model ? { model: params.model } : {}),
      ...(params.temperature !== undefined ? { temperature: params.temperature } : {}),
      ...(params.maxTokens !== undefined ? { max_tokens: params.maxTokens } : {}),
      ...(params.tools ? { tools: params.tools } : {}),
      ...(params.toolChoice !== undefined ? { tool_choice: params.toolChoice } : {}),
      ...(params.policyId ? { policy_id: params.policyId } : {}),
      ...(params.providerCredentialId ? { provider_credential_id: params.providerCredentialId } : {}),
      block_status_mode: params.blockStatusMode || "refusal_message",
    });
  }
}

/**
 * Wrap any async LLM call `(prompt: string) => Promise<string>` with input & output firewalling.
 */
export function protectLLM(
  client: LLMGuardClient,
  llmFn: (prompt: string) => Promise<string>,
  opts?: { policyId?: string; refusalMessage?: string }
) {
  const refusal = opts?.refusalMessage ?? "Request blocked by LLM Guard security policy.";
  return async (prompt: string): Promise<string> => {
    const inRes = await client.inspectInput(prompt, opts?.policyId);
    if (inRes.decision === "BLOCK" || inRes.decision === "REVIEW") {
      return refusal;
    }
    const safePrompt = inRes.decision === "SANITIZE" && inRes.sanitized_text ? inRes.sanitized_text : prompt;
    const rawOut = await llmFn(safePrompt);
    const outRes = await client.inspectOutput(rawOut, opts?.policyId);
    if (outRes.decision === "BLOCK" || outRes.decision === "REVIEW") {
      return refusal;
    }
    if (outRes.decision === "SANITIZE" && outRes.sanitized_text) {
      return outRes.sanitized_text;
    }
    return rawOut;
  };
}
