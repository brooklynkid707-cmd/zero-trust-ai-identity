import type { PublicConfig } from "./types";

/**
 * Two interchangeable sign-in strategies behind one interface:
 *
 *  - EntraAuth: MSAL.js against Microsoft Entra ID. Step-up uses the claims
 *    challenge returned by the API (Conditional Access authentication context).
 *  - DevAuth: tokens minted by the local API (AUTH_MODE=dev) with the same
 *    claim shapes, so the UI and API behave identically without a tenant.
 */
export interface AuthClient {
  readonly mode: "dev" | "entra";
  signedIn(): boolean;
  accountName(): string | null;
  signIn(persona?: string): Promise<void>;
  signOut(): Promise<void>;
  getToken(options?: { claims?: string; forceRefresh?: boolean }): Promise<string>;
}

const DEV_SESSION_KEY = "icp.dev.persona";

class DevAuth implements AuthClient {
  readonly mode = "dev" as const;
  private persona: string | null;
  private token: string | null = null;
  private steppedUp = false;

  constructor() {
    this.persona = sessionStorage.getItem(DEV_SESSION_KEY);
  }

  signedIn(): boolean {
    return this.persona !== null;
  }

  accountName(): string | null {
    return this.persona;
  }

  async signIn(persona = "analyst"): Promise<void> {
    this.persona = persona;
    this.token = null;
    this.steppedUp = false;
    sessionStorage.setItem(DEV_SESSION_KEY, persona);
  }

  async signOut(): Promise<void> {
    this.persona = null;
    this.token = null;
    sessionStorage.removeItem(DEV_SESSION_KEY);
  }

  async getToken(options: { claims?: string; forceRefresh?: boolean } = {}): Promise<string> {
    if (!this.persona) throw new Error("not signed in");
    const wantStepUp = Boolean(options.claims) || this.steppedUp;
    if (this.token && !options.forceRefresh && wantStepUp === this.steppedUp) return this.token;
    const response = await fetch("/dev/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ persona: this.persona, step_up: wantStepUp }),
    });
    if (!response.ok) throw new Error(`dev token request failed (${response.status})`);
    const body = (await response.json()) as { access_token: string };
    this.token = body.access_token;
    this.steppedUp = wantStepUp;
    return this.token;
  }
}

type Msal = typeof import("@azure/msal-browser");
type Pca = import("@azure/msal-browser").IPublicClientApplication;
type Account = import("@azure/msal-browser").AccountInfo;

class EntraAuth implements AuthClient {
  readonly mode = "entra" as const;
  private account: Account | null = null;

  private constructor(
    private readonly msal: Msal,
    private readonly pca: Pca,
    private readonly scopes: string[],
  ) {
    this.account = pca.getActiveAccount() ?? pca.getAllAccounts()[0] ?? null;
  }

  static async create(config: PublicConfig): Promise<EntraAuth> {
    const msal = await import("@azure/msal-browser");
    const pca = await msal.PublicClientApplication.createPublicClientApplication({
      auth: {
        clientId: config.spa_client_id,
        authority: `https://login.microsoftonline.com/${config.tenant_id}`,
        redirectUri: window.location.origin,
        clientCapabilities: ["CP1"], // advertise Continuous Access Evaluation support
      },
      cache: { cacheLocation: "sessionStorage" },
    });
    const redirect = await pca.handleRedirectPromise();
    if (redirect?.account) pca.setActiveAccount(redirect.account);
    return new EntraAuth(msal, pca, [config.api_scope]);
  }

  signedIn(): boolean {
    return this.account !== null;
  }

  accountName(): string | null {
    return this.account?.name ?? this.account?.username ?? null;
  }

  async signIn(): Promise<void> {
    const result = await this.pca.loginPopup({ scopes: this.scopes });
    this.account = result.account;
    this.pca.setActiveAccount(result.account);
  }

  async signOut(): Promise<void> {
    const account = this.account;
    this.account = null;
    await this.pca.logoutPopup({ account: account ?? undefined });
  }

  async getToken(options: { claims?: string; forceRefresh?: boolean } = {}): Promise<string> {
    if (!this.account) throw new Error("not signed in");
    // The API returns the challenge base64-encoded; MSAL expects the JSON string.
    const claims = options.claims ? window.atob(options.claims) : undefined;
    const request = { scopes: this.scopes, account: this.account, claims, forceRefresh: options.forceRefresh };
    try {
      if (claims) throw new this.msal.InteractionRequiredAuthError("step_up_required");
      return (await this.pca.acquireTokenSilent(request)).accessToken;
    } catch (error) {
      if (error instanceof this.msal.InteractionRequiredAuthError) {
        return (await this.pca.acquireTokenPopup({ scopes: this.scopes, account: this.account, claims })).accessToken;
      }
      throw error;
    }
  }
}

export async function createAuth(config: PublicConfig): Promise<AuthClient> {
  return config.auth_mode === "entra" ? EntraAuth.create(config) : new DevAuth();
}
