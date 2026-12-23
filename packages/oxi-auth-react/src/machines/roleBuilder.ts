import type { AuthClient } from "../client.ts";
import { type AuthFlowError, toAuthFlowError } from "../errors.ts";
import type {
  AssignRoleRequest,
  CanAnswer,
  ConfirmationRule,
  EditRoleRequest,
  PermissionCatalogItem,
  PermissionScope,
  RightsResponse,
  RoleItem,
  SetPersonalPermissionRequest,
} from "../types.ts";
import { StateStore } from "./store.ts";

export const MAX_CAN_QUESTIONS = 50;

export const MODULE_PERMISSION_CODES = [
  "auth.members.view",
  "auth.members.invite",
  "auth.members.manage",
  "auth.members.recover",
  "auth.roles.edit",
  "auth.roles.assign",
  "auth.places.manage",
  "auth.journal.view",
  "auth.agents.manage",
  "auth.services.manage",
  "auth.work.delegate",
  "auth.receipts.view",
  "auth.rights.ask",
  "auth.trusted_places.manage",
] as const;

export type ModulePermissionCode = (typeof MODULE_PERMISSION_CODES)[number];

/**
 * Built-in module permissions from `oxi-auth-core::rights::module`.
 * Projects append their own domain permissions to build a full role catalog.
 */
export const MODULE_PERMISSION_CATALOG: readonly PermissionCatalogItem[] = [
  {
    code: "auth.members.view",
    group: "auth.members",
    scope: "place",
    implies: [],
    confirmation: "not_needed",
    performers: ["person"],
  },
  {
    code: "auth.members.invite",
    group: "auth.members",
    scope: "place",
    implies: [],
    confirmation: "not_needed",
    performers: ["person"],
  },
  {
    code: "auth.members.manage",
    group: "auth.members",
    scope: "organization",
    implies: [],
    confirmation: "person",
    performers: ["person"],
  },
  {
    code: "auth.members.recover",
    group: "auth.members",
    scope: "organization",
    implies: [],
    confirmation: "person",
    performers: ["person"],
  },
  {
    code: "auth.roles.edit",
    group: "auth.roles",
    scope: "organization",
    implies: [],
    confirmation: "person",
    performers: ["person"],
  },
  {
    code: "auth.roles.assign",
    group: "auth.roles",
    scope: "place",
    implies: ["auth.members.view"],
    confirmation: "person",
    performers: ["person"],
  },
  {
    code: "auth.places.manage",
    group: "auth.places",
    scope: "place",
    implies: [],
    confirmation: "person",
    performers: ["person"],
  },
  {
    code: "auth.journal.view",
    group: "auth.audit",
    scope: "place",
    implies: [],
    confirmation: "not_needed",
    performers: ["person"],
  },
  {
    code: "auth.agents.manage",
    group: "auth.agents",
    scope: "organization",
    implies: [],
    confirmation: "person",
    performers: ["person"],
  },
  {
    code: "auth.services.manage",
    group: "auth.services",
    scope: "organization",
    implies: [],
    confirmation: "person",
    performers: ["person"],
  },
  {
    code: "auth.work.delegate",
    group: "auth.work",
    scope: "place",
    implies: [],
    confirmation: "not_needed",
    performers: ["person"],
  },
  {
    code: "auth.receipts.view",
    group: "auth.work",
    scope: "place",
    implies: [],
    confirmation: "not_needed",
    performers: ["person", "service"],
  },
  {
    code: "auth.rights.ask",
    group: "auth.rights",
    scope: "organization",
    implies: [],
    confirmation: "not_needed",
    performers: ["service"],
  },
  {
    code: "auth.trusted_places.manage",
    group: "auth.trusted_places",
    scope: "organization",
    implies: [],
    confirmation: "person",
    performers: ["person"],
  },
];

export type PermissionDisabledReason =
  | "place_closed"
  | "owner_role_locked"
  | "caller_lacks_permission"
  | "caller_lacks_implied_permission"
  | "can_check_denied";

export interface PermissionCheckboxItem {
  readonly code: string;
  readonly group: string;
  readonly scope: PermissionScope;
  readonly confirmation: ConfirmationRule;
  readonly implies: readonly string[];
  /** Checked directly by the user. */
  readonly explicitlyChecked: boolean;
  /** Explicitly checked permissions that transitively imply this permission. */
  readonly impliedBy: readonly string[];
  /** `true` when explicitly checked or implied by another checked permission. */
  readonly checked: boolean;
  /** `true` when the caller cannot grant or modify this permission. */
  readonly disabled: boolean;
  readonly disabledReason: PermissionDisabledReason | null;
}

export interface PermissionGroupView {
  readonly group: string;
  readonly items: readonly PermissionCheckboxItem[];
}

export type RoleDraftMode =
  | { readonly kind: "create" }
  | {
      readonly kind: "edit";
      readonly roleId: string;
      readonly isOwner: boolean;
      readonly originalName: string;
      readonly originalPermissions: readonly string[];
    };

export interface RoleDraft {
  readonly mode: RoleDraftMode;
  readonly name: string;
  readonly explicitPermissions: readonly string[];
}

export interface RoleBuilderState {
  readonly loading: boolean;
  readonly saving: boolean;
  readonly error: AuthFlowError | null;
  readonly stepUpRequired: boolean;
  readonly placeId: string | null;
  readonly catalog: readonly PermissionCatalogItem[];
  readonly callerRights: RightsResponse | null;
  readonly canChecks: Readonly<Record<string, CanAnswer>>;
  readonly roles: readonly RoleItem[];
  readonly draft: RoleDraft | null;
  readonly groups: readonly PermissionGroupView[];
  readonly effectivePermissions: readonly string[];
  readonly canEditRoles: boolean;
  readonly canAssignRoles: boolean;
  readonly lastCreatedId: string | null;
}

export type RoleBuilderAction =
  | { readonly type: "set_loading"; readonly loading: boolean }
  | { readonly type: "set_saving"; readonly saving: boolean }
  | { readonly type: "clear_error" }
  | { readonly type: "set_catalog"; readonly catalog: readonly PermissionCatalogItem[] }
  | {
      readonly type: "loaded";
      readonly placeId: string;
      readonly callerRights: RightsResponse;
      readonly roles: readonly RoleItem[];
    }
  | { readonly type: "can_checked"; readonly checks: Readonly<Record<string, CanAnswer>> }
  | { readonly type: "start_create"; readonly initialName: string }
  | { readonly type: "start_edit"; readonly role: RoleItem }
  | { readonly type: "cancel_draft" }
  | { readonly type: "set_draft_name"; readonly name: string }
  | { readonly type: "toggle_permission"; readonly code: string }
  | { readonly type: "uncheck_with_dependents"; readonly code: string }
  | { readonly type: "saved"; readonly createdId: string | null }
  | { readonly type: "role_retired"; readonly roleId: string }
  | { readonly type: "mutation_completed"; readonly createdId: string | null }
  | { readonly type: "failed"; readonly error: AuthFlowError };

/**
 * Collect every permission transitively implied by `code` (including `code` itself).
 * Cycle-safe via visited set.
 */
export function collectTransitiveImplications(
  code: string,
  catalog: readonly PermissionCatalogItem[],
): ReadonlySet<string> {
  const byCode = new Map<string, PermissionCatalogItem>();
  for (const item of catalog) {
    byCode.set(item.code, item);
  }
  const visited = new Set<string>([code]);
  const queue: string[] = [code];
  while (queue.length > 0) {
    const current = queue.shift();
    if (current === undefined) {
      break;
    }
    const spec = byCode.get(current);
    if (spec?.implies === undefined) {
      continue;
    }
    for (const implied of spec.implies) {
      if (!visited.has(implied)) {
        visited.add(implied);
        queue.push(implied);
      }
    }
  }
  return visited;
}

/**
 * For a set of explicitly checked permissions, compute a map from every transitively
 * implied permission to the sorted list of explicitly checked permissions that imply it.
 */
export function expandImpliedPermissions(
  explicit: ReadonlySet<string>,
  catalog: readonly PermissionCatalogItem[],
): ReadonlyMap<string, readonly string[]> {
  const impliedBy = new Map<string, Set<string>>();
  for (const source of explicit) {
    const closure = collectTransitiveImplications(source, catalog);
    for (const target of closure) {
      if (target === source) {
        continue;
      }
      let sources = impliedBy.get(target);
      if (sources === undefined) {
        sources = new Set<string>();
        impliedBy.set(target, sources);
      }
      sources.add(source);
    }
  }
  const result = new Map<string, readonly string[]>();
  for (const [target, sources] of impliedBy.entries()) {
    result.set(target, [...sources].sort());
  }
  return result;
}

function isPersonPerformable(code: string, catalog: readonly PermissionCatalogItem[]): boolean {
  const spec = catalog.find((item) => item.code === code);
  if (spec?.performers === undefined) {
    return true;
  }
  return spec.performers.includes("person");
}

function isPermanentCanDenial(answer: CanAnswer | undefined): boolean {
  if (answer === undefined || answer.allowed) {
    return false;
  }
  return answer.reason !== "step_up_required" && answer.reason !== "not_for_performer";
}

function checkPermissionGrantability(
  code: string,
  catalog: readonly PermissionCatalogItem[],
  callerRights: RightsResponse | null,
  canChecks: Readonly<Record<string, CanAnswer>>,
  ownerRoleLocked: boolean,
): PermissionDisabledReason | null {
  if (ownerRoleLocked) {
    return "owner_role_locked";
  }
  if (callerRights === null) {
    return "caller_lacks_permission";
  }
  if (callerRights.place_closed) {
    return "place_closed";
  }
  if (callerRights.is_owner) {
    return null;
  }
  if (isPersonPerformable(code, catalog) && isPermanentCanDenial(canChecks[code])) {
    return "can_check_denied";
  }
  const held = new Set(callerRights.permissions);
  if (!held.has(code)) {
    return "caller_lacks_permission";
  }
  const closure = collectTransitiveImplications(code, catalog);
  for (const dep of closure) {
    if (dep === code) {
      continue;
    }
    if (isPersonPerformable(dep, catalog) && isPermanentCanDenial(canChecks[dep])) {
      return "caller_lacks_implied_permission";
    }
    if (!held.has(dep)) {
      return "caller_lacks_implied_permission";
    }
  }
  return null;
}

export function computeCheckboxGroups(params: {
  readonly catalog: readonly PermissionCatalogItem[];
  readonly explicitPermissions: readonly string[];
  readonly callerRights: RightsResponse | null;
  readonly canChecks: Readonly<Record<string, CanAnswer>>;
  readonly ownerRoleLocked: boolean;
}): {
  readonly groups: readonly PermissionGroupView[];
  readonly effectivePermissions: readonly string[];
} {
  const explicitSet = new Set(params.explicitPermissions);
  const impliedMap = expandImpliedPermissions(explicitSet, params.catalog);
  const effectiveSet = new Set<string>(explicitSet);
  for (const implied of impliedMap.keys()) {
    effectiveSet.add(implied);
  }

  const groupOrder: string[] = [];
  const grouped = new Map<string, PermissionCheckboxItem[]>();
  for (const spec of params.catalog) {
    let list = grouped.get(spec.group);
    if (list === undefined) {
      list = [];
      grouped.set(spec.group, list);
      groupOrder.push(spec.group);
    }
    const explicitlyChecked = explicitSet.has(spec.code);
    const impliedBy = impliedMap.get(spec.code) ?? [];
    const disabledReason = checkPermissionGrantability(
      spec.code,
      params.catalog,
      params.callerRights,
      params.canChecks,
      params.ownerRoleLocked,
    );
    list.push({
      code: spec.code,
      group: spec.group,
      scope: spec.scope,
      confirmation: spec.confirmation ?? "not_needed",
      implies: spec.implies ?? [],
      explicitlyChecked,
      impliedBy,
      checked: explicitlyChecked || impliedBy.length > 0,
      disabled: disabledReason !== null,
      disabledReason,
    });
  }

  const groups: PermissionGroupView[] = groupOrder.map((group) => ({
    group,
    items: grouped.get(group) ?? [],
  }));

  return {
    groups,
    effectivePermissions: [...effectiveSet].sort(),
  };
}

export function computeRolePatchDiff(
  originalName: string,
  originalPermissions: readonly string[],
  draftName: string,
  effectivePermissions: readonly string[],
): EditRoleRequest {
  const origSet = new Set(originalPermissions);
  const nextSet = new Set(effectivePermissions);
  const add: string[] = [];
  const remove: string[] = [];

  for (const code of nextSet) {
    if (!origSet.has(code)) {
      add.push(code);
    }
  }
  for (const code of origSet) {
    if (!nextSet.has(code)) {
      remove.push(code);
    }
  }
  add.sort();
  remove.sort();

  const req: { name?: string; add?: readonly string[]; remove?: readonly string[] } = {};
  if (draftName !== originalName) {
    req.name = draftName;
  }
  if (add.length > 0) {
    req.add = add;
  }
  if (remove.length > 0) {
    req.remove = remove;
  }
  return req;
}

function recomputeDerived(state: RoleBuilderState): RoleBuilderState {
  const ownerRoleLocked =
    state.draft !== null && state.draft.mode.kind === "edit" && state.draft.mode.isOwner;
  const { groups, effectivePermissions } = computeCheckboxGroups({
    catalog: state.catalog,
    explicitPermissions: state.draft?.explicitPermissions ?? [],
    callerRights: state.callerRights,
    canChecks: state.canChecks,
    ownerRoleLocked,
  });

  const rights = state.callerRights;
  const canEdit =
    rights !== null &&
    !rights.place_closed &&
    (rights.is_owner || rights.permissions.includes("auth.roles.edit")) &&
    !isPermanentCanDenial(state.canChecks["auth.roles.edit"]);
  const canAssign =
    rights !== null &&
    !rights.place_closed &&
    (rights.is_owner || rights.permissions.includes("auth.roles.assign")) &&
    !isPermanentCanDenial(state.canChecks["auth.roles.assign"]);

  return {
    ...state,
    groups,
    effectivePermissions,
    canEditRoles: canEdit,
    canAssignRoles: canAssign,
  };
}

export function createInitialRoleBuilderState(
  catalog: readonly PermissionCatalogItem[] = MODULE_PERMISSION_CATALOG,
  placeId: string | null = null,
): RoleBuilderState {
  return recomputeDerived({
    loading: false,
    saving: false,
    error: null,
    stepUpRequired: false,
    placeId,
    catalog,
    callerRights: null,
    canChecks: {},
    roles: [],
    draft: null,
    groups: [],
    effectivePermissions: [],
    canEditRoles: false,
    canAssignRoles: false,
    lastCreatedId: null,
  });
}

export function roleBuilderReducer(
  state: RoleBuilderState,
  action: RoleBuilderAction,
): RoleBuilderState {
  switch (action.type) {
    case "set_loading":
      return {
        ...state,
        loading: action.loading,
        error: action.loading ? null : state.error,
        stepUpRequired: action.loading ? false : state.stepUpRequired,
      };
    case "set_saving":
      return {
        ...state,
        saving: action.saving,
        error: action.saving ? null : state.error,
        stepUpRequired: action.saving ? false : state.stepUpRequired,
      };
    case "clear_error":
      return { ...state, error: null, stepUpRequired: false };
    case "set_catalog":
      return recomputeDerived({ ...state, catalog: action.catalog });
    case "loaded":
      return recomputeDerived({
        ...state,
        loading: false,
        error: null,
        placeId: action.placeId,
        callerRights: action.callerRights,
        roles: action.roles,
      });
    case "can_checked":
      return recomputeDerived({
        ...state,
        canChecks: { ...state.canChecks, ...action.checks },
      });
    case "start_create":
      return recomputeDerived({
        ...state,
        error: null,
        draft: {
          mode: { kind: "create" },
          name: action.initialName,
          explicitPermissions: [],
        },
      });
    case "start_edit":
      return recomputeDerived({
        ...state,
        error: null,
        draft: {
          mode: {
            kind: "edit",
            roleId: action.role.id,
            isOwner: action.role.is_owner,
            originalName: action.role.name,
            originalPermissions: [...action.role.permissions],
          },
          name: action.role.name,
          explicitPermissions: [...action.role.permissions],
        },
      });
    case "cancel_draft":
      return recomputeDerived({ ...state, draft: null, error: null });
    case "set_draft_name":
      if (state.draft === null) {
        return state;
      }
      return {
        ...state,
        draft: { ...state.draft, name: action.name },
      };
    case "toggle_permission": {
      if (state.draft === null) {
        return state;
      }
      const ownerLocked = state.draft.mode.kind === "edit" && state.draft.mode.isOwner;
      const disabledReason = checkPermissionGrantability(
        action.code,
        state.catalog,
        state.callerRights,
        state.canChecks,
        ownerLocked,
      );
      if (disabledReason !== null) {
        return state;
      }
      const exists = state.draft.explicitPermissions.includes(action.code);
      const nextExplicit = exists
        ? state.draft.explicitPermissions.filter((p) => p !== action.code)
        : [...state.draft.explicitPermissions, action.code];
      return recomputeDerived({
        ...state,
        draft: { ...state.draft, explicitPermissions: nextExplicit },
      });
    }
    case "uncheck_with_dependents": {
      if (state.draft === null) {
        return state;
      }
      const ownerLocked = state.draft.mode.kind === "edit" && state.draft.mode.isOwner;
      if (ownerLocked) {
        return state;
      }
      const nextExplicit = state.draft.explicitPermissions.filter((candidate) => {
        if (candidate === action.code) {
          return false;
        }
        const closure = collectTransitiveImplications(candidate, state.catalog);
        return !closure.has(action.code);
      });
      return recomputeDerived({
        ...state,
        draft: { ...state.draft, explicitPermissions: nextExplicit },
      });
    }
    case "saved":
      return recomputeDerived({
        ...state,
        saving: false,
        error: null,
        draft: null,
        lastCreatedId: action.createdId,
      });
    case "role_retired":
      return recomputeDerived({
        ...state,
        saving: false,
        error: null,
        roles: state.roles.filter((r) => r.id !== action.roleId),
        draft:
          state.draft?.mode.kind === "edit" && state.draft.mode.roleId === action.roleId
            ? null
            : state.draft,
      });
    case "mutation_completed":
      return {
        ...state,
        saving: false,
        error: null,
        lastCreatedId: action.createdId,
      };
    case "failed":
      return {
        ...state,
        loading: false,
        saving: false,
        error: action.error,
        stepUpRequired: action.error.status === 403 && action.error.code === "step_up_required",
      };
  }
}

export interface RoleBuilderOptions {
  readonly client: AuthClient;
  readonly catalog?: readonly PermissionCatalogItem[];
  readonly initialPlaceId?: string | null;
  /** When true, automatically cross-checks catalog permissions via `POST /v1/auth/can` on load. */
  readonly verifyCallerWithCan?: boolean;
}

/**
 * Headless state controller for checkbox-based role assembly:
 * loads roles and caller rights (`GET /v1/auth/rights`, `POST /v1/auth/can`),
 * groups permissions, enforces implication dependencies and caller-grant bounds,
 * and saves/edits/retires roles, assignments, and personal permissions.
 */
export class RoleBuilderController {
  private readonly store: StateStore<RoleBuilderState, RoleBuilderAction>;
  private readonly client: AuthClient;
  private readonly verifyCallerWithCan: boolean;

  constructor(options: RoleBuilderOptions) {
    this.client = options.client;
    this.verifyCallerWithCan = options.verifyCallerWithCan ?? false;
    this.store = new StateStore(
      createInitialRoleBuilderState(
        options.catalog ?? MODULE_PERMISSION_CATALOG,
        options.initialPlaceId ?? null,
      ),
      roleBuilderReducer,
    );
  }

  get subscribe(): (listener: () => void) => () => void {
    return this.store.subscribe;
  }

  get getSnapshot(): () => RoleBuilderState {
    return this.store.getSnapshot;
  }

  setCatalog(catalog: readonly PermissionCatalogItem[]): void {
    this.store.dispatch({ type: "set_catalog", catalog });
  }

  clearError(): void {
    this.store.dispatch({ type: "clear_error" });
  }

  startCreateRole(initialName = ""): void {
    this.store.dispatch({ type: "start_create", initialName });
  }

  startEditRole(roleId: string): boolean {
    const role = this.store.getSnapshot().roles.find((r) => r.id === roleId);
    if (role === undefined) {
      return false;
    }
    this.store.dispatch({ type: "start_edit", role });
    return true;
  }

  cancelDraft(): void {
    this.store.dispatch({ type: "cancel_draft" });
  }

  setDraftName(name: string): void {
    this.store.dispatch({ type: "set_draft_name", name });
  }

  togglePermission(code: string): void {
    this.store.dispatch({ type: "toggle_permission", code });
  }

  uncheckWithDependents(code: string): void {
    this.store.dispatch({ type: "uncheck_with_dependents", code });
  }

  async load(placeId?: string | null): Promise<boolean> {
    const targetPlace = placeId !== undefined ? placeId : this.store.getSnapshot().placeId;
    this.store.dispatch({ type: "set_loading", loading: true });
    try {
      const placeArg = targetPlace ?? undefined;
      const [callerRights, rolesRes] = await Promise.all([
        this.client.getMyRights(placeArg),
        this.client.listRoles(placeArg),
      ]);
      this.store.dispatch({
        type: "loaded",
        placeId: callerRights.place_id,
        callerRights,
        roles: rolesRes.roles,
      });
      if (this.verifyCallerWithCan) {
        await this.verifyPermissionsWithCan(undefined, callerRights.place_id);
      }
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async verifyPermissionsWithCan(
    permissionCodes?: readonly string[],
    placeId?: string,
  ): Promise<Readonly<Record<string, CanAnswer>> | null> {
    const snap = this.store.getSnapshot();
    const resolvedPlace = placeId ?? snap.placeId ?? snap.callerRights?.place_id;
    if (resolvedPlace === undefined) {
      return null;
    }
    const codes =
      permissionCodes ??
      snap.catalog
        .filter((item) => item.performers === undefined || item.performers.includes("person"))
        .map((item) => item.code);
    if (codes.length === 0) {
      return {};
    }
    try {
      const checks: Record<string, CanAnswer> = {};
      for (let i = 0; i < codes.length; i += MAX_CAN_QUESTIONS) {
        const batch = codes.slice(i, i + MAX_CAN_QUESTIONS);
        const res = await this.client.checkCan({
          questions: batch.map((permission) => ({ permission, place_id: resolvedPlace })),
        });
        for (let j = 0; j < batch.length; j += 1) {
          const code = batch[j];
          const answer = res.answers[j];
          if (code !== undefined) {
            checks[code] = res.active && answer !== undefined ? answer : { allowed: false };
          }
        }
      }
      this.store.dispatch({ type: "can_checked", checks });
      return checks;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async saveDraft(): Promise<string | null> {
    const snap = this.store.getSnapshot();
    if (snap.draft === null) {
      return null;
    }
    const trimmedName = snap.draft.name.trim();
    if (trimmedName.length === 0) {
      this.store.dispatch({
        type: "failed",
        error: { code: "invalid_request", status: 400 },
      });
      return null;
    }

    this.store.dispatch({ type: "set_saving", saving: true });
    try {
      if (snap.draft.mode.kind === "create") {
        const created = await this.client.createRole({
          name: trimmedName,
          permissions: snap.effectivePermissions,
        });
        this.store.dispatch({ type: "saved", createdId: created.id });
        await this.load(snap.placeId);
        return created.id;
      }

      const patch = computeRolePatchDiff(
        snap.draft.mode.originalName,
        snap.draft.mode.originalPermissions,
        trimmedName,
        snap.effectivePermissions,
      );
      const roleId = snap.draft.mode.roleId;
      await this.client.editRole(roleId, patch);
      this.store.dispatch({ type: "saved", createdId: roleId });
      await this.load(snap.placeId);
      return roleId;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async retireRole(roleId: string): Promise<boolean> {
    this.store.dispatch({ type: "set_saving", saving: true });
    try {
      await this.client.retireRole(roleId);
      this.store.dispatch({ type: "role_retired", roleId });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async assignRole(req: AssignRoleRequest): Promise<string | null> {
    this.store.dispatch({ type: "set_saving", saving: true });
    try {
      const res = await this.client.assignRole(req);
      this.store.dispatch({ type: "mutation_completed", createdId: res.id });
      return res.id;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async revokeAssignment(assignmentId: string): Promise<boolean> {
    this.store.dispatch({ type: "set_saving", saving: true });
    try {
      await this.client.revokeAssignment(assignmentId);
      this.store.dispatch({ type: "mutation_completed", createdId: null });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async setPersonalPermission(req: SetPersonalPermissionRequest): Promise<string | null> {
    this.store.dispatch({ type: "set_saving", saving: true });
    try {
      const res = await this.client.setPersonalPermission(req);
      this.store.dispatch({ type: "mutation_completed", createdId: res.id });
      return res.id;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async liftPersonalPermission(personalId: string): Promise<boolean> {
    this.store.dispatch({ type: "set_saving", saving: true });
    try {
      await this.client.liftPersonalPermission(personalId);
      this.store.dispatch({ type: "mutation_completed", createdId: null });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }
}
