import type { AuthClient } from "./auth";

/** Thrown when the API answers 401 insufficient_claims (Conditional Access auth context step-up). */
export class StepUpRequired extends Error {
  constructor(readonly claims: string) {
    super("step-up authentication required");
  }
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

interface ErrorBody {
  error?: string;
  error_description?: string;
  claims?: string;
}

export class Api {
  constructor(private readonly auth: AuthClient) {}

  async request<T>(path: string, init: { method?: string; body?: unknown; claims?: string } = {}): Promise<T> {
    const token = await this.auth.getToken({ claims: init.claims });
    const response = await fetch(path, {
      method: init.method ?? "GET",
      headers: {
        Authorization: `Bearer ${token}`,
        ...(init.body !== undefined ? { "Content-Type": "application/json" } : {}),
      },
      body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
    });
    if (response.ok) return (await response.json()) as T;

    const body = (await response.json().catch(() => ({}))) as ErrorBody;
    if (response.status === 401 && body.error === "insufficient_claims" && body.claims) {
      throw new StepUpRequired(body.claims);
    }
    throw new ApiError(response.status, body.error ?? "error", body.error_description ?? response.statusText);
  }

  get<T>(path: string): Promise<T> {
    return this.request<T>(path);
  }

  post<T>(path: string, body?: unknown, claims?: string): Promise<T> {
    return this.request<T>(path, { method: "POST", body: body ?? {}, claims });
  }
}

/** Agent-side call used by the simulator: the agent's own workload token, not the user's. */
export async function callBrokerAsAgent<T>(agentId: string, payload: unknown): Promise<T> {
  const tokenResponse = await fetch("/dev/agent-token", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ agent_id: agentId }),
  });
  if (!tokenResponse.ok) throw new Error("could not obtain an agent token");
  const { access_token } = (await tokenResponse.json()) as { access_token: string };
  const response = await fetch("/api/broker/authorize", {
    method: "POST",
    headers: { Authorization: `Bearer ${access_token}`, "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const body = (await response.json()) as T & ErrorBody;
  if (!response.ok) throw new ApiError(response.status, body.error ?? "error", body.error_description ?? "request failed");
  return body;
}
