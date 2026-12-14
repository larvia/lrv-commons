import { TokenRejectionReason } from './token';

/**
 * Base of the errors of this package: the shape of a Feathers error (`type: 'FeathersError'`), so the Feathers error
 * handler answers its status instead of turning it into a 500. Express handlers can use `code` and `toJSON()` directly.
 */
export class FeathersLikeError<TData = unknown> extends Error {
  readonly type = 'FeathersError';
  readonly errors = {};

  constructor(readonly name: string, readonly code: number, readonly className: string, message: string, readonly data: TData) {
    super(message);
    // Each subclass keeps its own prototype, so `instanceof` works for all of them.
    Object.setPrototypeOf(this, new.target.prototype);
  }

  toJSON() {
    return { name: this.name, message: this.message, code: this.code, className: this.className, data: this.data, errors: this.errors };
  }
}

/** 403 with the shape of a Feathers `Forbidden` error. */
export class PermissionDeniedError extends FeathersLikeError<Record<string, unknown> | undefined> {
  constructor(message = 'You do not have the correct permissions.', data?: Record<string, unknown>) {
    super('Forbidden', 403, 'forbidden', message, data);
  }
}

/** 401 for a rejected token, with the reason in `data.reason`, so every service answers it the same way. */
export class TokenRejectedError extends FeathersLikeError<{ reason: TokenRejectionReason }> {
  constructor(reason: TokenRejectionReason, message = 'The access token was rejected.') {
    super('NotAuthenticated', 401, 'not-authenticated', message, { reason });
  }
}

/** 401 with the shape of a Feathers `NotAuthenticated` error, for a call without valid credentials. */
export class NotAuthenticatedError extends FeathersLikeError {
  constructor(message = 'Not authenticated', data?: unknown) {
    super('NotAuthenticated', 401, 'not-authenticated', message, data);
  }
}

/** 405 with the shape of a Feathers `MethodNotAllowed` error, for a service method no policy declares. */
export class MethodNotAllowedError extends FeathersLikeError<Record<string, unknown> | undefined> {
  constructor(message: string, data?: Record<string, unknown>) {
    super('MethodNotAllowed', 405, 'method-not-allowed', message, data);
  }
}

/**
 * True for an error with the shape of a Feathers error: the Feathers ones and the ones of this package, which are
 * not `instanceof FeathersError` because Feathers is not a dependency. Use it wherever a service tells handled
 * errors apart, such as a Rollbar middleware that must not report (with the token in the headers) every 401, 403
 * or 405 of the policies.
 */
export const isFeathersLikeError = (error: unknown): boolean =>
  typeof error === 'object' && error !== null && (error as { type?: unknown }).type === 'FeathersError';
