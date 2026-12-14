import 'reflect-metadata';
import { ForbiddenException, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';

import { PermissionDeniedError } from '../errors';

import { authorize, authorizeAny } from './feathers';
import { requireAnyPermission, requirePermissions } from './express';
import { policy, RoutePolicy } from '../policies';
import {
  AccessDenialReason, AccessPolicy, assertPolicyPermissions, PolicyAccessGuard, REQUIRED_PERMISSIONS_KEY, RequirePermissions, ROUTE_POLICY_KEY,
} from './nest';

const permissions = { stockings: 'find:create' };

describe('Feathers hooks', () => {
  const buildContext = (provider?: string): any => ({ params: { provider, authentication: { payload: { permissions } } } });

  it('lets an external call through when every permission is granted', () => {
    const context = buildContext('rest');

    expect(authorize('stockings:find', 'stockings:create')(context)).toBe(context);
  });

  it('rejects an external call that lacks a permission', () => {
    expect(() => authorize('stockings:delete')(buildContext('rest'))).toThrow(PermissionDeniedError);
  });

  it('trusts internal calls', () => {
    const context = buildContext(undefined);

    expect(authorize('stockings:delete')(context)).toBe(context);
  });

  it('accepts any of several permissions with authorizeAny', () => {
    expect(() => authorizeAny('stockings:delete', 'stockings:find')(buildContext('rest'))).not.toThrow();
  });

  it('fails when the hook is declared with a malformed key or without keys', () => {
    expect(() => authorize('stockings')).toThrow('Invalid permission key');
    expect(() => authorize()).toThrow('needs at least one permission');
  });

  it('keeps the rule when the error of authorizeAny is changed', () => {
    const hook = authorizeAny('stockings:delete', 'harvests:find');

    try {
      hook(buildContext('rest'));
    } catch (error) {
      ((error as PermissionDeniedError).data?.anyOf as string[]).push('stockings:find');
    }

    expect(() => hook(buildContext('rest'))).toThrow(PermissionDeniedError);
  });

  describe('typed contexts, without any', () => {
    // `params.authentication` as @feathersjs/authentication 4 types it.
    interface FeathersContext {
      params: { provider?: string; authentication?: { strategy?: string; [key: string]: any } };
    }

    // A context of a service declared with interfaces, without index signatures.
    interface ServiceAuthentication {
      strategy: string;
      accessToken: string;
      payload: { companyId: string; permissions?: { [key: string]: any } };
    }

    interface ServiceContext {
      params: { provider?: string; authentication?: ServiceAuthentication };
    }

    const feathersContext: FeathersContext = { params: { provider: 'rest', authentication: { strategy: 'jwt', payload: { permissions } } } };
    const serviceContext: ServiceContext = {
      params: { provider: 'rest', authentication: { strategy: 'jwt', accessToken: 'token', payload: { companyId: 'company-1', permissions } } },
    };

    it('takes the context type of Feathers 4', () => {
      expect(authorize('stockings:find')(feathersContext)).toBe(feathersContext);
      expect(authorizeAny('stockings:delete', 'stockings:find')(feathersContext)).toBe(feathersContext);
      expect(() => authorize('stockings:delete')(feathersContext)).toThrow(PermissionDeniedError);
    });

    it('takes a context declared with interfaces', () => {
      expect(authorize('stockings:create')(serviceContext)).toBe(serviceContext);
      expect(authorizeAny('stockings:delete', 'stockings:create')(serviceContext)).toBe(serviceContext);
      expect(() => authorizeAny('stockings:delete')(serviceContext)).toThrow(PermissionDeniedError);
    });
  });
});

describe('Express middleware', () => {
  const buildResponse = () => {
    const res: any = { json: jest.fn() };
    res.status = jest.fn().mockReturnValue(res);
    return res;
  };

  it('calls next when the permission is granted', () => {
    const next = jest.fn();

    requirePermissions('stockings:create')({ authentication: { payload: { permissions } } }, buildResponse(), next);

    expect(next).toHaveBeenCalled();
  });

  it('answers 403 when the permission is missing', () => {
    const res = buildResponse();
    const next = jest.fn();

    requirePermissions('stockings:delete')({ user: { permissions } }, res, next);

    expect(res.status).toHaveBeenCalledWith(403);
    expect(res.json).toHaveBeenCalledWith(expect.objectContaining({ code: 403, data: { permission: 'stockings:delete' } }));
    expect(next).not.toHaveBeenCalled();
  });

  it('fails when the middleware is declared with a malformed key or without keys', () => {
    expect(() => requirePermissions('stockings')).toThrow('Invalid permission key');
    expect(() => requirePermissions()).toThrow('requirePermissions() needs at least one permission.');
  });

  describe('requireAnyPermission', () => {
    it('calls next when one of the permissions is granted', () => {
      const next = jest.fn();

      requireAnyPermission('stockings:delete', 'stockings:create')({ authentication: { payload: { permissions } } }, buildResponse(), next);

      expect(next).toHaveBeenCalled();
    });

    it('reads the permissions from req.user too', () => {
      const next = jest.fn();

      requireAnyPermission('harvests:find', 'stockings:find')({ user: { permissions } }, buildResponse(), next);

      expect(next).toHaveBeenCalled();
    });

    it('answers 403 with the accepted permissions when none is granted', () => {
      const res = buildResponse();
      const next = jest.fn();

      requireAnyPermission('stockings:delete', 'harvests:find')({ authentication: { payload: { permissions } } }, res, next);

      expect(res.status).toHaveBeenCalledWith(403);
      expect(res.json).toHaveBeenCalledWith({
        name: 'Forbidden',
        message: 'You do not have the correct permissions.',
        code: 403,
        className: 'forbidden',
        data: { anyOf: ['stockings:delete', 'harvests:find'] },
        errors: {},
      });
      expect(next).not.toHaveBeenCalled();
    });

    it('answers 403 without a token payload', () => {
      const res = buildResponse();
      const next = jest.fn();

      requireAnyPermission('stockings:find')({}, res, next);

      expect(res.status).toHaveBeenCalledWith(403);
      expect(next).not.toHaveBeenCalled();
    });

    it('keeps the rule of the route when a 403 body is changed', () => {
      const middleware = requireAnyPermission('stockings:delete', 'harvests:find');
      const req = { authentication: { payload: { permissions } } };
      const res = buildResponse();
      const next = jest.fn();

      middleware(req, res, jest.fn());
      res.json.mock.calls[0][0].data.anyOf.push('stockings:find');
      middleware(req, buildResponse(), next);

      expect(next).not.toHaveBeenCalled();
    });

    it('fails when the middleware is declared with a malformed key or without keys', () => {
      expect(() => requireAnyPermission('stockings:find', 'stockings')).toThrow('Invalid permission key');
      expect(() => requireAnyPermission()).toThrow('requireAnyPermission() needs at least one permission.');
    });
  });
});

describe('Nest adapter', () => {
  it('stores the required permissions as metadata', () => {
    class StockingsController {
      @RequirePermissions('stockings:create')
      create() {
        return true;
      }
    }

    expect(Reflect.getMetadata(REQUIRED_PERMISSIONS_KEY, StockingsController.prototype.create)).toEqual(['stockings:create']);
  });

  it('stores the policy of a route as metadata', () => {
    const routePolicy = policy.permissions({ all: ['stockings:create'] });

    class StockingsController {
      @AccessPolicy(routePolicy)
      create() {
        return true;
      }
    }

    expect(Reflect.getMetadata(ROUTE_POLICY_KEY, StockingsController.prototype.create)).toBe(routePolicy);
  });

  it.each([
    policy.self({ from: 'token' }),
    policy.apiKey(),
    policy.serviceSecret(),
    policy.authenticated({ serviceSecret: true }),
    policy.permissions({ all: ['stockings:create'] }, { serviceSecret: true }),
    policy.permissions({ all: ['stockings:create'] }, { self: { from: 'param', param: 'userId' } }),
  ])('refuses at boot a policy the guard would not apply in full: %j', (routePolicy) => {
    expect(() => AccessPolicy(routePolicy)).toThrow('AccessPolicy only applies public, authenticated and permissions without self or serviceSecret.');
  });

  describe('assertPolicyPermissions', () => {
    it('passes with every key of all and one of any', () => {
      expect(() => assertPolicyPermissions(permissions, { kind: 'permissions', all: ['stockings:find'], any: ['stockings:create', 'stockings:delete'] })).not.toThrow();
    });

    it.each([
      [{ kind: 'permissions', all: ['stockings:delete'] }, 'wrongPermissions'],
      [{ kind: 'permissions', any: ['stockings:delete', 'stockings:update'] }, 'wrongPermissions'],
      [{ kind: 'permissions', all: ['stockings:find'], any: ['stockings:delete'] }, 'wrongPermissions'],
      [{ kind: 'permissions' }, 'noPolicy'],
    ])('answers 403 to %j', (rule, reason) => {
      const forbidden = jest.fn((denial: AccessDenialReason) => new Error(denial));

      expect(() => assertPolicyPermissions(permissions, rule as never, forbidden)).toThrow(reason);
    });

    it('tells a token without permissions apart', () => {
      expect(() => assertPolicyPermissions(undefined, { kind: 'permissions', all: ['stockings:find'] }, (reason) => new Error(reason))).toThrow('noPermissions');
    });

    it('answers a Nest ForbiddenException by default', () => {
      expect(() => assertPolicyPermissions(permissions, { kind: 'permissions', all: ['stockings:delete'] })).toThrow(ForbiddenException);
    });
  });

  describe('PolicyAccessGuard', () => {
    const context: any = { getHandler: () => undefined, getClass: () => undefined };

    class TestGuard extends PolicyAccessGuard {
      readonly authenticateMock = jest.fn(async (): Promise<Record<string, unknown>> => ({ sub: '5001', permissions }));
      readonly validateSessionMock = jest.fn();

      protected authenticate() {
        return this.authenticateMock();
      }

      protected validateSession(payload: unknown, ctx: unknown) {
        return this.validateSessionMock(payload, ctx);
      }
    }

    const guardFor = (routePolicy?: RoutePolicy) => new TestGuard({ getAllAndOverride: () => routePolicy } as any);

    it('lets a public route through without authenticating', async () => {
      const guard = guardFor(policy.public('Liveness probe.'));

      await expect(guard.canActivate(context)).resolves.toBe(true);
      expect(guard.authenticateMock).not.toHaveBeenCalled();
    });

    it('needs a valid session on an authenticated route', async () => {
      const guard = guardFor(policy.authenticated());
      guard.authenticateMock.mockRejectedValueOnce(new Error('401'));

      await expect(guard.canActivate(context)).rejects.toThrow('401');
      await expect(guard.canActivate(context)).resolves.toBe(true);
    });

    it('checks the keys of a permissions route', async () => {
      await expect(guardFor(policy.permissions({ all: ['stockings:create'] })).canActivate(context)).resolves.toBe(true);
      await expect(guardFor(policy.permissions({ all: ['stockings:delete'] })).canActivate(context)).rejects.toThrow(ForbiddenException);
    });

    it.each([
      undefined,
      policy.self({ from: 'token' }),
      policy.apiKey(),
      policy.serviceSecret(),
    ])('answers 403 to a route without a policy it applies: %j', async (routePolicy) => {
      const guard = guardFor(routePolicy);

      await expect(guard.canActivate(context)).rejects.toThrow('This route does not declare who can call it.');
      expect(guard.authenticateMock).not.toHaveBeenCalled();
    });

    it('runs the session check of the service after the token', async () => {
      const guard = guardFor(policy.authenticated());
      guard.validateSessionMock.mockRejectedValueOnce(new Error('no membership'));

      await expect(guard.canActivate(context)).rejects.toThrow('no membership');
      expect(guard.validateSessionMock).toHaveBeenCalledWith({ sub: '5001', permissions }, context);
    });

    it('injects the Reflector into a subclass without its own constructor', () => {
      @Injectable()
      class WithoutConstructorGuard extends PolicyAccessGuard {
        protected async authenticate() {
          return {};
        }
      }

      expect(Reflect.getMetadata('design:paramtypes', WithoutConstructorGuard)).toEqual([Reflector]);
    });

    it('answers the 403 of the service', async () => {
      class OwnForbiddenGuard extends TestGuard {
        protected forbidden(reason: AccessDenialReason) {
          return new Error(`own ${reason}`);
        }
      }
      const guard = new OwnForbiddenGuard({ getAllAndOverride: () => policy.permissions({ any: ['stockings:delete'] }) } as any);

      await expect(guard.canActivate(context)).rejects.toThrow('own wrongPermissions');
    });
  });
});
