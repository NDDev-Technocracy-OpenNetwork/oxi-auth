import { type ReactNode, useEffect, useMemo, useRef, useSyncExternalStore } from "react";
import type { AuthClient } from "../client.ts";
import { useAuthClient } from "../context.tsx";
import {
  MODULE_PERMISSION_CATALOG,
  RoleBuilderController,
  type RoleBuilderState,
} from "../machines/roleBuilder.ts";
import type {
  AssignRoleRequest,
  CanAnswer,
  PermissionCatalogItem,
  SetPersonalPermissionRequest,
} from "../types.ts";
import { type AuthFlowUiOptions, type AuthFlowUiResult, useResolvedFlowUi } from "../ui.tsx";

export interface UseRoleBuilderOptions extends AuthFlowUiOptions {
  readonly client?: AuthClient;
  readonly catalog?: readonly PermissionCatalogItem[];
  readonly initialPlaceId?: string | null;
  /** Cross-check caller permissions via `POST /v1/auth/can` after loading rights. */
  readonly verifyCallerWithCan?: boolean;
  /** Automatically fetch rights and roles on mount. Defaults to `true`. */
  readonly autoLoad?: boolean;
}

export interface RoleBuilderActions {
  readonly load: (placeId?: string | null) => Promise<boolean>;
  readonly verifyPermissionsWithCan: (
    permissionCodes?: readonly string[],
    placeId?: string,
  ) => Promise<Readonly<Record<string, CanAnswer>> | null>;
  readonly startCreateRole: (initialName?: string) => void;
  readonly startEditRole: (roleId: string) => boolean;
  readonly cancelDraft: () => void;
  readonly setDraftName: (name: string) => void;
  readonly togglePermission: (code: string) => void;
  readonly uncheckWithDependents: (code: string) => void;
  readonly saveDraft: () => Promise<string | null>;
  readonly retireRole: (roleId: string) => Promise<boolean>;
  readonly assignRole: (req: AssignRoleRequest) => Promise<string | null>;
  readonly revokeAssignment: (assignmentId: string) => Promise<boolean>;
  readonly setPersonalPermission: (req: SetPersonalPermissionRequest) => Promise<string | null>;
  readonly liftPersonalPermission: (personalId: string) => Promise<boolean>;
  readonly clearError: () => void;
}

export interface UseRoleBuilderResult extends AuthFlowUiResult {
  readonly state: RoleBuilderState;
  readonly actions: RoleBuilderActions;
}

export function useRoleBuilder(options: UseRoleBuilderOptions = {}): UseRoleBuilderResult {
  const client = useAuthClient(options.client);
  const ui = useResolvedFlowUi(options);
  const catalog = options.catalog ?? MODULE_PERMISSION_CATALOG;
  const initialCatalogRef = useRef(catalog);

  const controller = useMemo(
    () =>
      new RoleBuilderController({
        client,
        catalog: initialCatalogRef.current,
        ...(options.initialPlaceId !== undefined ? { initialPlaceId: options.initialPlaceId } : {}),
        ...(options.verifyCallerWithCan !== undefined
          ? { verifyCallerWithCan: options.verifyCallerWithCan }
          : {}),
      }),
    [client, options.initialPlaceId, options.verifyCallerWithCan],
  );

  useEffect(() => {
    controller.setCatalog(catalog);
  }, [controller, catalog]);

  const state = useSyncExternalStore(
    controller.subscribe,
    controller.getSnapshot,
    controller.getSnapshot,
  );

  const autoLoad = options.autoLoad ?? true;
  useEffect(() => {
    if (autoLoad) {
      void controller.load();
    }
  }, [controller, autoLoad]);

  const actions = useMemo<RoleBuilderActions>(
    () => ({
      load: (placeId) => controller.load(placeId),
      verifyPermissionsWithCan: (permissionCodes, placeId) =>
        controller.verifyPermissionsWithCan(permissionCodes, placeId),
      startCreateRole: (initialName) => controller.startCreateRole(initialName),
      startEditRole: (roleId) => controller.startEditRole(roleId),
      cancelDraft: () => controller.cancelDraft(),
      setDraftName: (name) => controller.setDraftName(name),
      togglePermission: (code) => controller.togglePermission(code),
      uncheckWithDependents: (code) => controller.uncheckWithDependents(code),
      saveDraft: () => controller.saveDraft(),
      retireRole: (roleId) => controller.retireRole(roleId),
      assignRole: (req) => controller.assignRole(req),
      revokeAssignment: (assignmentId) => controller.revokeAssignment(assignmentId),
      setPersonalPermission: (req) => controller.setPersonalPermission(req),
      liftPersonalPermission: (personalId) => controller.liftPersonalPermission(personalId),
      clearError: () => controller.clearError(),
    }),
    [controller],
  );

  return { state, actions, ...ui };
}

export interface RoleBuilderFlowProps extends UseRoleBuilderOptions {
  readonly children: (flow: UseRoleBuilderResult) => ReactNode;
}

/** Headless render-prop slot component for checkbox-based role building. */
export function RoleBuilderFlow({ children, ...options }: RoleBuilderFlowProps): ReactNode {
  const flow = useRoleBuilder(options);
  return children(flow);
}
