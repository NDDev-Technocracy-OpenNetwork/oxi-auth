import type { AuthClient } from "../client.ts";
import { type AuthFlowError, toAuthFlowError } from "../errors.ts";
import type {
  CreateInvitationRequest,
  InvitationResponse,
  MemberCardResponse,
  MemberStatusFilter,
  OnboardMemberRequest,
  OnboardMemberResponse,
  RecoverMemberContactRequest,
  RecoverMemberContactResponse,
  RenewInvitationRequest,
} from "../types.ts";
import { StateStore } from "./store.ts";

export type MemberActionKind =
  | "load"
  | "load_more"
  | "open_card"
  | "create_invitation"
  | "renew_invitation"
  | "revoke_invitation"
  | "onboard_member"
  | "suspend_member"
  | "resume_member"
  | "end_member"
  | "sign_out_member"
  | "recover_contact"
  | "confirm_recovery";

export interface MemberRecoveryChallengeState {
  readonly membershipId: string;
  readonly challenge: RecoverMemberContactResponse;
}

export interface MembersAndInvitationsState {
  readonly loading: boolean;
  readonly loadingMore: boolean;
  readonly busyAction: MemberActionKind | null;
  readonly error: AuthFlowError | null;
  readonly stepUpRequired: boolean;
  readonly placeIdFilter: string | null;
  readonly statusFilter: MemberStatusFilter | null;
  readonly members: readonly MemberCardResponse[];
  readonly nextAfter: string | null;
  readonly selectedMember: MemberCardResponse | null;
  readonly invitations: readonly InvitationResponse[];
  readonly lastOnboarded: OnboardMemberResponse | null;
  readonly lastRecoveryChallenge: MemberRecoveryChallengeState | null;
}

export type MembersAndInvitationsAction =
  | { readonly type: "start_action"; readonly action: MemberActionKind }
  | { readonly type: "clear_error" }
  | {
      readonly type: "set_filters";
      readonly placeId: string | null;
      readonly status: MemberStatusFilter | null;
    }
  | {
      readonly type: "loaded";
      readonly members: readonly MemberCardResponse[];
      readonly nextAfter: string | null;
      readonly invitations: readonly InvitationResponse[];
    }
  | {
      readonly type: "loaded_more";
      readonly members: readonly MemberCardResponse[];
      readonly nextAfter: string | null;
    }
  | { readonly type: "member_card_loaded"; readonly card: MemberCardResponse }
  | { readonly type: "close_member_card" }
  | { readonly type: "invitation_created"; readonly invitation: InvitationResponse }
  | { readonly type: "invitation_renewed"; readonly invitation: InvitationResponse }
  | { readonly type: "invitation_revoked"; readonly invitationId: string }
  | { readonly type: "member_onboarded"; readonly onboarded: OnboardMemberResponse }
  | {
      readonly type: "member_status_updated";
      readonly membershipId: string;
      readonly status: "active" | "suspended" | "ended";
    }
  | { readonly type: "member_signed_out" }
  | {
      readonly type: "member_contact_recovery_started";
      readonly membershipId: string;
      readonly challenge: RecoverMemberContactResponse;
    }
  | { readonly type: "member_recovery_confirmed"; readonly membershipId: string }
  | { readonly type: "failed"; readonly error: AuthFlowError };

export function createInitialMembersAndInvitationsState(
  initialPlaceId: string | null = null,
): MembersAndInvitationsState {
  return {
    loading: false,
    loadingMore: false,
    busyAction: null,
    error: null,
    stepUpRequired: false,
    placeIdFilter: initialPlaceId,
    statusFilter: null,
    members: [],
    nextAfter: null,
    selectedMember: null,
    invitations: [],
    lastOnboarded: null,
    lastRecoveryChallenge: null,
  };
}

function updateMemberInList(
  members: readonly MemberCardResponse[],
  membershipId: string,
  updater: (member: MemberCardResponse) => MemberCardResponse,
): readonly MemberCardResponse[] {
  return members.map((m) => (m.membership_id === membershipId ? updater(m) : m));
}

export function membersAndInvitationsReducer(
  state: MembersAndInvitationsState,
  action: MembersAndInvitationsAction,
): MembersAndInvitationsState {
  switch (action.type) {
    case "start_action":
      return {
        ...state,
        loading: action.action === "load" ? true : state.loading,
        loadingMore: action.action === "load_more" ? true : state.loadingMore,
        busyAction: action.action,
        error: null,
        stepUpRequired: false,
      };
    case "clear_error":
      return { ...state, error: null, stepUpRequired: false };
    case "set_filters":
      return {
        ...state,
        placeIdFilter: action.placeId,
        statusFilter: action.status,
      };
    case "loaded":
      return {
        ...state,
        loading: false,
        loadingMore: false,
        busyAction: null,
        error: null,
        members: action.members,
        nextAfter: action.nextAfter,
        invitations: action.invitations,
      };
    case "loaded_more":
      return {
        ...state,
        loadingMore: false,
        busyAction: null,
        error: null,
        members: [...state.members, ...action.members],
        nextAfter: action.nextAfter,
      };
    case "member_card_loaded":
      return {
        ...state,
        busyAction: null,
        selectedMember: action.card,
        members: updateMemberInList(state.members, action.card.membership_id, () => action.card),
      };
    case "close_member_card":
      return { ...state, selectedMember: null };
    case "invitation_created":
      return {
        ...state,
        busyAction: null,
        invitations: [action.invitation, ...state.invitations],
      };
    case "invitation_renewed":
      return {
        ...state,
        busyAction: null,
        invitations: state.invitations.map((inv) =>
          inv.id === action.invitation.id ? action.invitation : inv,
        ),
      };
    case "invitation_revoked":
      return {
        ...state,
        busyAction: null,
        invitations: state.invitations.filter((inv) => inv.id !== action.invitationId),
      };
    case "member_onboarded":
      return {
        ...state,
        busyAction: null,
        lastOnboarded: action.onboarded,
      };
    case "member_status_updated": {
      const updater = (m: MemberCardResponse): MemberCardResponse => ({
        ...m,
        status: action.status,
      });
      return {
        ...state,
        busyAction: null,
        members: updateMemberInList(state.members, action.membershipId, updater),
        selectedMember:
          state.selectedMember !== null &&
          state.selectedMember.membership_id === action.membershipId
            ? updater(state.selectedMember)
            : state.selectedMember,
      };
    }
    case "member_signed_out":
      return { ...state, busyAction: null };
    case "member_contact_recovery_started":
      return {
        ...state,
        busyAction: null,
        lastRecoveryChallenge: {
          membershipId: action.membershipId,
          challenge: action.challenge,
        },
      };
    case "member_recovery_confirmed": {
      const clearPending = (m: MemberCardResponse): MemberCardResponse => {
        const { recovery_pending_since: _, ...rest } = m;
        return rest;
      };
      return {
        ...state,
        busyAction: null,
        members: updateMemberInList(state.members, action.membershipId, clearPending),
        selectedMember:
          state.selectedMember !== null &&
          state.selectedMember.membership_id === action.membershipId
            ? clearPending(state.selectedMember)
            : state.selectedMember,
      };
    }
    case "failed":
      return {
        ...state,
        loading: false,
        loadingMore: false,
        busyAction: null,
        error: action.error,
        stepUpRequired: action.error.status === 403 && action.error.code === "step_up_required",
      };
  }
}

export interface MembersAndInvitationsOptions {
  readonly client: AuthClient;
  readonly initialPlaceId?: string | null;
  readonly pageSize?: number;
}

/**
 * Headless state controller for organization members and invitations:
 * place/status filtering, invitations with `requires_second_factor`, desk onboarding,
 * suspend/resume/end/sign-out, contact recovery assistance, and org recovery confirmation.
 */
export class MembersAndInvitationsController {
  private readonly store: StateStore<MembersAndInvitationsState, MembersAndInvitationsAction>;
  private readonly client: AuthClient;
  private readonly pageSize: number | undefined;

  constructor(options: MembersAndInvitationsOptions) {
    this.client = options.client;
    this.pageSize = options.pageSize;
    this.store = new StateStore(
      createInitialMembersAndInvitationsState(options.initialPlaceId ?? null),
      membersAndInvitationsReducer,
    );
  }

  get subscribe(): (listener: () => void) => () => void {
    return this.store.subscribe;
  }

  get getSnapshot(): () => MembersAndInvitationsState {
    return this.store.getSnapshot;
  }

  clearError(): void {
    this.store.dispatch({ type: "clear_error" });
  }

  closeMemberCard(): void {
    this.store.dispatch({ type: "close_member_card" });
  }

  async load(filters?: {
    readonly placeId?: string | null;
    readonly status?: MemberStatusFilter | null;
    readonly limit?: number;
  }): Promise<boolean> {
    const current = this.store.getSnapshot();
    const placeId = filters?.placeId !== undefined ? filters.placeId : current.placeIdFilter;
    const status = filters?.status !== undefined ? filters.status : current.statusFilter;
    const limit = filters?.limit ?? this.pageSize;

    this.store.dispatch({ type: "set_filters", placeId, status });
    this.store.dispatch({ type: "start_action", action: "load" });
    try {
      const [membersRes, invitationsRes] = await Promise.all([
        this.client.listMembers({
          ...(placeId !== null ? { place_id: placeId } : {}),
          ...(status !== null ? { status } : {}),
          ...(limit !== undefined ? { limit } : {}),
        }),
        this.client.listInvitations(placeId !== null ? { place_id: placeId } : {}),
      ]);
      this.store.dispatch({
        type: "loaded",
        members: membersRes.members,
        nextAfter: membersRes.next_after ?? null,
        invitations: invitationsRes.invitations,
      });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async loadMore(limit?: number): Promise<boolean> {
    const snap = this.store.getSnapshot();
    if (snap.nextAfter === null) {
      return false;
    }
    this.store.dispatch({ type: "start_action", action: "load_more" });
    try {
      const pageLimit = limit ?? this.pageSize;
      const res = await this.client.listMembers({
        ...(snap.placeIdFilter !== null ? { place_id: snap.placeIdFilter } : {}),
        ...(snap.statusFilter !== null ? { status: snap.statusFilter } : {}),
        after: snap.nextAfter,
        ...(pageLimit !== undefined ? { limit: pageLimit } : {}),
      });
      this.store.dispatch({
        type: "loaded_more",
        members: res.members,
        nextAfter: res.next_after ?? null,
      });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  setPlaceFilter(placeId: string | null): Promise<boolean> {
    return this.load({ placeId });
  }

  setStatusFilter(status: MemberStatusFilter | null): Promise<boolean> {
    return this.load({ status });
  }

  async openMemberCard(membershipId: string): Promise<MemberCardResponse | null> {
    this.store.dispatch({ type: "start_action", action: "open_card" });
    try {
      const card = await this.client.getMemberCard(membershipId);
      this.store.dispatch({ type: "member_card_loaded", card });
      return card;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async createInvitation(req: CreateInvitationRequest): Promise<InvitationResponse | null> {
    this.store.dispatch({ type: "start_action", action: "create_invitation" });
    try {
      const invitation = await this.client.createInvitation(req);
      this.store.dispatch({ type: "invitation_created", invitation });
      return invitation;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async renewInvitation(
    invitationId: string,
    req: RenewInvitationRequest = {},
  ): Promise<InvitationResponse | null> {
    this.store.dispatch({ type: "start_action", action: "renew_invitation" });
    try {
      const invitation = await this.client.renewInvitation(invitationId, req);
      this.store.dispatch({ type: "invitation_renewed", invitation });
      return invitation;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async revokeInvitation(invitationId: string): Promise<boolean> {
    this.store.dispatch({ type: "start_action", action: "revoke_invitation" });
    try {
      await this.client.revokeInvitation(invitationId);
      this.store.dispatch({ type: "invitation_revoked", invitationId });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async onboardMember(req: OnboardMemberRequest): Promise<OnboardMemberResponse | null> {
    this.store.dispatch({ type: "start_action", action: "onboard_member" });
    try {
      const onboarded = await this.client.onboardMember(req);
      this.store.dispatch({ type: "member_onboarded", onboarded });
      return onboarded;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async suspendMember(membershipId: string): Promise<boolean> {
    this.store.dispatch({ type: "start_action", action: "suspend_member" });
    try {
      await this.client.suspendMember(membershipId);
      this.store.dispatch({
        type: "member_status_updated",
        membershipId,
        status: "suspended",
      });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async resumeMember(membershipId: string): Promise<boolean> {
    this.store.dispatch({ type: "start_action", action: "resume_member" });
    try {
      await this.client.resumeMember(membershipId);
      this.store.dispatch({
        type: "member_status_updated",
        membershipId,
        status: "active",
      });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async endMember(membershipId: string): Promise<boolean> {
    this.store.dispatch({ type: "start_action", action: "end_member" });
    try {
      await this.client.endMember(membershipId);
      this.store.dispatch({
        type: "member_status_updated",
        membershipId,
        status: "ended",
      });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async signOutMember(membershipId: string): Promise<boolean> {
    this.store.dispatch({ type: "start_action", action: "sign_out_member" });
    try {
      await this.client.signOutMember(membershipId);
      this.store.dispatch({ type: "member_signed_out" });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async recoverMemberContact(
    membershipId: string,
    req: RecoverMemberContactRequest,
  ): Promise<RecoverMemberContactResponse | null> {
    this.store.dispatch({ type: "start_action", action: "recover_contact" });
    try {
      const challenge = await this.client.recoverMemberContact(membershipId, req);
      this.store.dispatch({
        type: "member_contact_recovery_started",
        membershipId,
        challenge,
      });
      return challenge;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async confirmMemberRecovery(membershipId: string): Promise<boolean> {
    this.store.dispatch({ type: "start_action", action: "confirm_recovery" });
    try {
      await this.client.confirmMemberRecovery(membershipId);
      this.store.dispatch({ type: "member_recovery_confirmed", membershipId });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }
}
