import { createContext, type ReactNode, useContext } from "react";
import type { AuthClient } from "./client.ts";
import { AuthApiError } from "./errors.ts";

const AuthClientContext = createContext<AuthClient | null>(null);

export interface AuthClientProviderProps {
  readonly client: AuthClient;
  readonly children: ReactNode;
}

/**
 * Provides a shared `AuthClient` instance to all headless hooks and slot components.
 */
export function AuthClientProvider({ client, children }: AuthClientProviderProps): ReactNode {
  return <AuthClientContext.Provider value={client}>{children}</AuthClientContext.Provider>;
}

/**
 * Resolves the active `AuthClient` from explicit hook options or `AuthClientProvider`.
 */
export function useAuthClient(explicit?: AuthClient): AuthClient {
  const fromContext = useContext(AuthClientContext);
  const resolved = explicit ?? fromContext;
  if (resolved === null) {
    throw new AuthApiError({ code: "invalid_config", status: 0 });
  }
  return resolved;
}
