import { invoke } from '@tauri-apps/api/core';
import { WorkspaceApprovalReview, WorkspaceApprovalSnapshot } from './approval-inbox';

/** Dedicated trusted workspace path, deliberately not the global connector
 * bridge or legacy inbox. The future page owns disposal and invalidation. */
export function createWorkspaceApprovalReview(): WorkspaceApprovalReview {
  return new WorkspaceApprovalReview(
    signal => WorkspaceApprovalSnapshot.read(
      () => invoke<unknown>('prepare_workspace_approvals'), fetch, signal),
    (decisionToken, id, allow) =>
      invoke<unknown>('respond_workspace_approval', { decisionToken, id, allow }),
  );
}
