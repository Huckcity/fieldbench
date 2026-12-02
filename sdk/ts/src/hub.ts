/**
 * Standard-`fetch` REST client for Fieldbench Team Trace Hub (`fb-hub`).
 * Works identically in Node.js 22+ and modern browsers with zero dependencies.
 */

import type {
  AssertionSuiteReport,
  HubAuthResponse,
  HubHealthResponse,
  HubProject,
  HubResourceRef,
  HubSharePayload,
} from "./types.ts";

export type FetchLike = (
  input: string | URL,
  init?: RequestInit,
) => Promise<Response>;

export interface HubClientOptions {
  baseUrl?: string;
  token?: string | null;
  fetchImpl?: FetchLike;
}

export interface RunAssertOptions {
  schemaId?: string;
  dtMs?: number;
}

export class FieldbenchHubError extends Error {
  readonly status: number;
  readonly body: string;

  constructor(message: string, status: number, body = "") {
    super(message);
    this.name = "FieldbenchHubError";
    this.status = status;
    this.body = body;
  }
}

function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

export class FieldbenchHubClient {
  readonly baseUrl: string;
  private authToken: string | null;
  private readonly fetchImpl: FetchLike;

  constructor(options: HubClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? "http://127.0.0.1:8080").replace(
      /\/+$/,
      "",
    );
    this.authToken = options.token ?? null;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  get token(): string | null {
    return this.authToken;
  }

  setToken(token: string | null): void {
    this.authToken = token;
  }

  private async requestJson<T>(
    method: string,
    path: string,
    body?: Record<string, unknown>,
  ): Promise<T> {
    const url = `${this.baseUrl}${path}`;
    const headers: Record<string, string> = {
      Accept: "application/json",
    };
    if (this.authToken) {
      headers["Authorization"] = `Bearer ${this.authToken}`;
    }
    const init: RequestInit = { method, headers };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }

    const resp = await this.fetchImpl(url, init);
    const text = await resp.text();
    if (!resp.ok) {
      throw new FieldbenchHubError(
        `Hub ${method} ${path} failed with HTTP ${resp.status}: ${text || resp.statusText}`,
        resp.status,
        text,
      );
    }
    if (!text.trim()) {
      return {} as T;
    }
    try {
      return JSON.parse(text) as T;
    } catch (err) {
      throw new FieldbenchHubError(
        `Hub returned invalid JSON for ${method} ${path}: ${String(err)}`,
        resp.status,
        text,
      );
    }
  }

  health(): Promise<HubHealthResponse> {
    return this.requestJson<HubHealthResponse>("GET", "/api/v1/health");
  }

  async login(email: string, password: string): Promise<HubAuthResponse> {
    const res = await this.requestJson<HubAuthResponse>(
      "POST",
      "/api/v1/auth/login",
      { email, password },
    );
    const tok = res.token ?? res.access_token;
    if (typeof tok === "string" && tok.length > 0) {
      this.authToken = tok;
    }
    return res;
  }

  createProject(name: string, description = ""): Promise<HubProject> {
    return this.requestJson<HubProject>("POST", "/api/v1/projects", {
      name,
      description,
    });
  }

  listProjects(): Promise<HubProject[]> {
    return this.requestJson<HubProject[]>("GET", "/api/v1/projects");
  }

  uploadSchema(
    projectId: string,
    filename: string,
    content: string,
  ): Promise<HubResourceRef> {
    const pid = encodeURIComponent(projectId);
    return this.requestJson<HubResourceRef>(
      "POST",
      `/api/v1/projects/${pid}/schemas`,
      { filename, content },
    );
  }

  uploadTrace(
    projectId: string,
    filename: string,
    content: Uint8Array,
    schemaId?: string,
  ): Promise<HubResourceRef> {
    const pid = encodeURIComponent(projectId);
    const payload: Record<string, unknown> = {
      filename,
      content_base64: bytesToBase64(content),
    };
    if (schemaId !== undefined) {
      payload["schema_id"] = schemaId;
    }
    return this.requestJson<HubResourceRef>(
      "POST",
      `/api/v1/projects/${pid}/traces`,
      payload,
    );
  }

  async runAssert(
    projectId: string,
    traceId: string,
    suiteFbt: string,
    options: RunAssertOptions = {},
  ): Promise<AssertionSuiteReport> {
    const pid = encodeURIComponent(projectId);
    const payload: Record<string, unknown> = {
      trace_id: traceId,
      suite_fbt: suiteFbt,
    };
    if (options.schemaId !== undefined) {
      payload["schema_id"] = options.schemaId;
    }
    if (options.dtMs !== undefined) {
      payload["dt_ms"] = options.dtMs;
    }
    const res = await this.requestJson<
      AssertionSuiteReport | { report: AssertionSuiteReport }
    >("POST", `/api/v1/projects/${pid}/assert`, payload);
    if ("report" in res && res.report) {
      return res.report;
    }
    return res as AssertionSuiteReport;
  }

  getShare(shareToken: string): Promise<HubSharePayload> {
    const tok = encodeURIComponent(shareToken);
    return this.requestJson<HubSharePayload>("GET", `/api/v1/shares/${tok}`);
  }
}
