import { Reflector } from '@nestjs/core';
import { CanActivate, ExecutionContext, ForbiddenException, Injectable, SetMetadata } from '@nestjs/common';

import { hasAllPermissions, hasAnyPermission, parsePermissionKey } from '../permissions';
import { PermissionsPolicy, RoutePolicy } from '../policies';
import { AccessTokenPayload, PermissionKey, PermissionsMap } from '../types';

export const REQUIRED_PERMISSIONS_KEY = 'lrv:required-permissions';

/** Declares the permissions an endpoint (or every endpoint of a controller) requires. */
export const RequirePermissions = (...keys: PermissionKey[]) => {
  keys.forEach(parsePermissionKey);
  return SetMetadata(REQUIRED_PERMISSIONS_KEY, keys);
};

export const ROUTE_POLICY_KEY = 'lrv:route-policy';

// The policies a Nest guard can apply: self, apiKey and serviceSecret need what only the Express guard reads.
const APPLIED_POLICY_KINDS: RoutePolicy['kind'][] = ['public', 'authenticated', 'permissions'];

/**
 * Declares who can call a route (or every route of a controller); `PolicyAccessGuard` rejects a route without one.
 * Throws at boot for a policy the guard would not apply in full, so the owner or a service is not left with a 403.
 */
export const AccessPolicy = (routePolicy: RoutePolicy) => {
  const appliesInFull = APPLIED_POLICY_KINDS.includes(routePolicy.kind)
    && !('self' in routePolicy && routePolicy.self)
    && !('serviceSecret' in routePolicy && routePolicy.serviceSecret);

  if (!appliesInFull) {
    throw new Error('AccessPolicy only applies public, authenticated and permissions without self or serviceSecret.');
  }

  return SetMetadata(ROUTE_POLICY_KEY, routePolicy);
};

/** Why the guard answers 403: the route declares no policy it applies, the token has no permissions, or one is missing. */
export type AccessDenialReason = 'noPolicy' | 'noPermissions' | 'wrongPermissions';

const FORBIDDEN_MESSAGES: Readonly<Record<AccessDenialReason, string>> = Object.freeze({
  noPolicy: 'This route does not declare who can call it.',
  noPermissions: 'You do not have the correct permissions.',
  wrongPermissions: 'You do not have the correct permissions.',
});

/** The default 403 of the guard. */
export const forbiddenException = (reason: AccessDenialReason) => new ForbiddenException(FORBIDDEN_MESSAGES[reason]);

/** Throws the 403 of `forbidden` unless the permissions hold every key of `all` and one of `any`. */
export const assertPolicyPermissions = (
  permissions: PermissionsMap | null | undefined,
  { all, any }: PermissionsPolicy,
  forbidden: (reason: AccessDenialReason) => Error = forbiddenException,
) => {
  if (!all?.length && !any?.length) {
    // A permissions policy without keys (policy.permissions never builds one) never lets a call through.
    throw forbidden('noPolicy');
  }

  if (!permissions) {
    throw forbidden('noPermissions');
  }

  if ((all?.length && !hasAllPermissions(permissions, all)) || (any?.length && !hasAnyPermission(permissions, any))) {
    throw forbidden('wrongPermissions');
  }
};

/**
 * Base of the only guard of a Nest service, registered as APP_GUARD so every route goes through it. It applies the
 * policy the route declares with `@AccessPolicy`: `public` passes, `authenticated` needs a valid session and
 * `permissions` also its keys. A route without a policy, or with one it does not apply, answers 403.
 * The service implements `authenticate` (verify the token, run the token checks and return the claims, or throw its
 * 401) and may override `validateSession` (for example, the membership must still open the company) and `forbidden`
 * (its own 403).
 */
// Injectable so a subclass without its own constructor still gets the Reflector injected.
@Injectable()
export abstract class PolicyAccessGuard implements CanActivate {
  constructor(protected readonly reflector: Reflector) { }

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const routePolicy = this.reflector.getAllAndOverride<RoutePolicy | undefined>(ROUTE_POLICY_KEY, [context.getHandler(), context.getClass()]);

    if (!routePolicy || !APPLIED_POLICY_KINDS.includes(routePolicy.kind)) {
      throw this.forbidden('noPolicy');
    }

    if (routePolicy.kind === 'public') {
      return true;
    }

    const payload = await this.authenticate(context);
    await this.validateSession(payload, context);

    if (routePolicy.kind === 'permissions') {
      assertPolicyPermissions(payload.permissions, routePolicy, (reason) => this.forbidden(reason));
    }

    return true;
  }

  /** The claims of a verified token of the request; throws the 401 of the service otherwise. */
  protected abstract authenticate(context: ExecutionContext): Promise<Partial<AccessTokenPayload>>;

  /** Checks of the session beyond the token; throws to reject it. None by default. */
  protected validateSession(_payload: Partial<AccessTokenPayload>, _context: ExecutionContext): Promise<void> | void { }

  protected forbidden(reason: AccessDenialReason): Error {
    return forbiddenException(reason);
  }
}
