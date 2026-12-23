import { type ReactNode, useEffect, useMemo, useSyncExternalStore } from "react";
import type { AuthClient } from "../client.ts";
import { useAuthClient } from "../context.tsx";
import {
  MembersAndInvitationsController,
  type MembersAndInvitationsState,
} from "../machines/membersAndInvitations.ts";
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
import { type AuthFlowUiOptions, type AuthFlowUiResult, useResolvedFlowUi } from "../ui.tsx";

export interface UseMembersAndInvitationsOptions extends AuthFlowUiOptions {
  readonly client?: AuthClient;
  readonly initialPlaceId?: string | null;
  readonly pageSize?: number;
  /** Automatically fetch members and invitations on mount. Defaults to `true`. */
  readonly autoLoad?: boolean;
}

export interface MembersAndInvitationsActions {
  readonly load: (filters?: {
    readonly placeId?: string | null;
    readonly status?: MemberStatusFilter | null;
    readonly limit?: number;
  }) => Promise<boolean>;
  readonly loadMore: (limit?: number) => Promise<boolean>;
  readonly setPlaceFilter: (placeId: string | null) => Promise<boolean>;
  readonly setStatusFilter: (status: MemberStatusFilter | null) => Promise<boolean>;
  readonly openMemberCard: (membershipId: string) => Promise<MemberCardResponse | null>;
  readonly closeMemberCard: () => void;
  readonly createInvitation: (req: CreateInvitationRequest) => Promise<InvitationResponse | null>;
  readonly renewInvitation: (
    invitationId: string,
    req?: RenewInvitationRequest,
  ) => Promise<InvitationResponse | null>;
  readonly revokeInvitation: (invitationId: string) => Promise<boolean>;
  readonly onboardMember: (req: OnboardMemberRequest) => Promise<OnboardMemberResponse | null>;
  readonly suspendMember: (membershipId: string) => Promise<boolean>;
  readonly resumeMember: (membershipId: string) => Promise<boolean>;
  readonly endMember: (membershipId: string) => Promise<boolean>;
  readonly signOutMember: (membershipId: string) => Promise<boolean>;
  readonly recoverMemberContact: (
    membershipId: string,
    req: RecoverMemberContactRequest,
  ) => Promise<RecoverMemberContactResponse | null>;
  readonly confirmMemberRecovery: (membershipId: string) => Promise<boolean>;
  readonly clearError: () => void;
}

export interface UseMembersAndInvitationsResult extends AuthFlowUiResult {
  readonly state: MembersAndInvitationsState;
  readonly actions: MembersAndInvitationsActions;
}

export function useMembersAndInvitations(
  options: UseMembersAndInvitationsOptions = {},
): UseMembersAndInvitationsResult {
  const client = useAuthClient(options.client);
  const ui = useResolvedFlowUi(options);

  const controller = useMemo(
    () =>
      new MembersAndInvitationsController({
        client,
        ...(options.initialPlaceId !== undefined ? { initialPlaceId: options.initialPlaceId } : {}),
        ...(options.pageSize !== undefined ? { pageSize: options.pageSize } : {}),
      }),
    [client, options.initialPlaceId, options.pageSize],
  );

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

  const actions = useMemo<MembersAndInvitationsActions>(
    () => ({
      load: (filters) => controller.load(filters),
      loadMore: (limit) => controller.loadMore(limit),
      setPlaceFilter: (placeId) => controller.setPlaceFilter(placeId),
      setStatusFilter: (status) => controller.setStatusFilter(status),
      openMemberCard: (membershipId) => controller.openMemberCard(membershipId),
      closeMemberCard: () => controller.closeMemberCard(),
      createInvitation: (req) => controller.createInvitation(req),
      renewInvitation: (invitationId, req) => controller.renewInvitation(invitationId, req),
      revokeInvitation: (invitationId) => controller.revokeInvitation(invitationId),
      onboardMember: (req) => controller.onboardMember(req),
      suspendMember: (membershipId) => controller.suspendMember(membershipId),
      resumeMember: (membershipId) => controller.resumeMember(membershipId),
      endMember: (membershipId) => controller.endMember(membershipId),
      signOutMember: (membershipId) => controller.signOutMember(membershipId),
      recoverMemberContact: (membershipId, req) =>
        controller.recoverMemberContact(membershipId, req),
      confirmMemberRecovery: (membershipId) => controller.confirmMemberRecovery(membershipId),
      clearError: () => controller.clearError(),
    }),
    [controller],
  );

  return { state, actions, ...ui };
}

export interface MembersAndInvitationsFlowProps extends UseMembersAndInvitationsOptions {
  readonly children: (flow: UseMembersAndInvitationsResult) => ReactNode;
}

/** Headless render-prop slot component for members and invitations management. */
export function MembersAndInvitationsFlow({
  children,
  ...options
}: MembersAndInvitationsFlowProps): ReactNode {
  const flow = useMembersAndInvitations(options);
  return children(flow);
}
