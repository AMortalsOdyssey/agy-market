import { ChallengeStore } from 'agy-plugin-kit/guard';
import type { ConfirmationChallenge } from '../types.js';

const CHALLENGE_TTL_MS = 5 * 60_000;
const MAX_PENDING_CHALLENGES = 1024;

/**
 * One-time SHA-256 bound confirmation guard backed by `agy-plugin-kit/guard`
 * (bounded capacity, constant-time hash verification, unified metadata storage & expiry sweep).
 * Ensures AI agents never silently install, update, uninstall, or restore plugins without user approval.
 */
export class ConfirmationGuard {
  private readonly store = new ChallengeStore<Record<string, unknown>>({
    ttlMs: CHALLENGE_TTL_MS,
    maxEntries: MAX_PENDING_CHALLENGES,
    prefix: 'mkt_',
    idBytes: 12,
  });

  issue(
    action: string,
    target: string,
    payloadKey: string,
    summary: string,
    risks: string[],
    meta?: Record<string, unknown>,
  ): ConfirmationChallenge {
    const scopeKey = `${action}\n${target}`;
    const stored = this.store.issue(payloadKey, scopeKey, meta);
    return {
      challengeId: stored.id,
      action,
      target,
      summary,
      risks,
      expiresAt: new Date(stored.expiresAt).toISOString(),
    };
  }

  consumeWithMeta<TMeta extends Record<string, unknown> = Record<string, unknown>>(
    challengeId: string | undefined,
    action: string,
    target: string,
    payloadKey: string,
  ): { ok: true; meta?: TMeta } | { ok: false } {
    const res = this.store.consumeWithMeta(challengeId, payloadKey, `${action}\n${target}`);
    if (!res.ok) return { ok: false };
    return res.meta !== undefined ? { ok: true, meta: res.meta as TMeta } : { ok: true };
  }

  consume(challengeId: string | undefined, action: string, target: string, payloadKey: string): boolean {
    return this.store.consume(challengeId, payloadKey, `${action}\n${target}`);
  }

  dispose(): void {
    this.store.dispose();
  }
}
