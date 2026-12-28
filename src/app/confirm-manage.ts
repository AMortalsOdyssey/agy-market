import type { BridgeRpcResult } from 'agy-plugin-kit/bridge';
import { bridge } from './bridge';
import type { ConfirmationChallenge } from './types';

function isChallenge(raw: unknown): raw is ConfirmationChallenge {
  if (!raw || typeof raw !== 'object') return false;
  const obj = raw as Record<string, unknown>;
  return (
    typeof obj.challengeId === 'string' &&
    typeof obj.summary === 'string' &&
    Array.isArray(obj.risks)
  );
}

/**
 * Call `app_manage` and transparently handle post-extraction `NEEDS_CONFIRMATION` challenges
 * (e.g. newly discovered capability red-lines or archive TOCTOU re-confirmation) via a user modal.
 */
export async function callAppManageWithConfirm<T = unknown>(
  payload: Record<string, unknown>,
  confirmChallenge?: (challenge: ConfirmationChallenge) => Promise<boolean>,
): Promise<BridgeRpcResult<T>> {
  let currentPayload = { ...payload };
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const res = await bridge.callTool<T>('app_manage', currentPayload);
    if (res.ok || res.code !== 'NEEDS_CONFIRMATION' || !isChallenge(res.challenge) || !confirmChallenge) {
      return res;
    }
    const approved = await confirmChallenge(res.challenge);
    if (!approved) {
      return { ok: false, code: 'CANCELLED', error: 'Cancelled by user / 用户已取消' };
    }
    currentPayload = {
      ...payload,
      challengeId: res.challenge.challengeId,
    };
  }
  return { ok: false, code: 'CONFIRMATION_FAILED', error: 'Confirmation retry limit exceeded' };
}
