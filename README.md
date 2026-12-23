# lrv-commons

Shared code of the LARVIA services.

## Authorization

The access token carries the permissions of the user in the active company (`permissions` claim:
`{ model: "action:action" }`). Check them by key (`model:action`), never by role:

```ts
import { authorize, assertPermission, resolveCompanyScope } from 'lrv-commons';

// Feathers: before: { create: [authenticate('jwt'), authorize('stockings:create')] }
// Express:  app.post('/route', authenticate('jwt'), requirePermissions('stockings:create'), handler)
// Nest:     import { AccessPolicy, PolicyAccessGuard } from 'lrv-commons/dist/nest';
//           @AccessPolicy(policy.permissions({ all: ['stockings:create'] })); a route without a policy is rejected.

const companyId = resolveCompanyScope(payload, query.companyId); // another company only with companies:access-any
```

Added in 1.2.0, all optional:

```ts
// Express, one of several permissions is enough:
app.get('/route', authenticate('jwt'), requireAnyPermission('historical-company-balances:find', 'payments:create'), handler);

// Other permissions that open any company, and companies the service resolved itself (no I/O here).
const options = { anyCompanyPermissions: [ACCESS_ANY_COMPANY_PERMISSION, MANAGE_ANY_COMPANY_PERMISSION], allowedCompanyIds };
resolveCompanyScope(payload, query.companyId, options);
resolveCompanyFilter(payload, options); // { companyId }, { companyId: { $in } } or {}
resolveCompanyIds(payload, options); // the same companies as a list, or undefined for any company (no filter)

// JWT strategy, after Feathers verified the signature:
classifyAccessToken({ header, payload }); // { kind: 'user' | 'integration' } or { kind: 'invalid', reason }
```

`CLIENT_VISIBLE_ROLE_KEYS` is the list of role templates company admins can assign, as in lrv-auth-service.

Added in 1.3.0: declared policies and deny-by-default. Feathers and Express stay out of the dependencies: each
service passes its own `authenticate('jwt')` and `JWTStrategy`.

```ts
// Every Feathers method declares its policy; an undeclared method answers 405, an unregistered service 403.
const policies = defineServicePolicies({
  payments: { find: policy.permissions({ all: ['payments:find'] }) },
  users: { get: policy.permissions({ all: ['users:get'] }, { self: { from: 'id' } }) }, // the own record needs no key
  'header-settings': {}, // closed to external calls
});
app.hooks({ before: { all: [createServicePolicyHook({ policies, authenticate: authentication.hooks.authenticate('jwt') })] } });

// Every Express route goes through secureRoute, so it cannot exist without a policy.
const { secureRoute } = createSecureRoute({ authenticate: authenticate('jwt'), getServiceSecret: () => process.env.AUTHENTICATION_SECRET_SERVICE });
secureRoute(app, 'post', '/payments/upload', policy.permissions({ all: ['payments:upload'] }), uploadPayments);
secureRoute(app, 'get', '/users/:userId/balance', policy.self({ from: 'param', param: 'userId' }, { serviceSecret: true }), getBalance);
listRoutePolicies(app, Object.keys(app.services)); // coverage test: a route without policy skipped secureRoute (the
// /<path> and /<path>/:__feathersId routes of each service are left out; pass any id-less custom method route too)

// The 'jwt' strategy with the token checks: 'enforce' (default) answers 401, 'log' only logs.
const AccessTokenStrategy = withAccessTokenChecks(JWTStrategy, { mode: parseTokenCheckMode(process.env.ACCESS_TOKEN_CHECK_MODE), logger });
authentication.register('jwt', new AccessTokenStrategy());
```

Policies: `public(reason)`, `authenticated()`, `self(target)`, `permissions({ all | any }, { self })`, `apiKey()`
and `serviceSecret()`. A Feathers `self` reads `id` (get, update, patch, remove), a `query` or a `data` field; an
Express one, a route `param` the path declares, or the `token` (a token without `sub` is never self). Only Express
routes accept the service secret. `defineServicePolicies` and `secureRoute` throw at boot for a rule they cannot apply.
`isServiceSecret` compares in constant time.

The errors of this package have the shape of Feathers errors (`type: 'FeathersError'`), but they are not
`instanceof FeathersError`. Feathers answers them with the right status. A middleware that tells handled errors
apart, such as a Rollbar middleware that skips Feathers errors, must use `isFeathersLikeError(err)`; otherwise it
reports every 401, 403 and 405 of the policies, with the token of the request.

1.4.0 removes the retired `roles.TECHNICAL_SUPPORT`: `getHigherRole` ignores it in an old token, and it is no
longer in `STAFF_ROLE_KEYS`.

1.5.0 requires the token of the current lrv-auth-service:
- a user token without a numeric `mv` is rejected as `missingMembershipVersion` (a 401); the integration channel needs
  no `mv`. `isTokenOutdated` counts a token without `mv` as outdated.
- the checks enforce by default: `parseTokenCheckMode` and `withAccessTokenChecks` answer 401 unless the mode is
  exactly `'log'`. Set `ACCESS_TOKEN_CHECK_MODE=log` to only log.
- without `getMembershipVersion` the checks read no membership, so a token must carry `mv` 0; a service whose
  tokens carry other versions passes its own reader.

Every service moves to v1.5.0 in the same deployment as lrv-auth-service.

1.6.0 adds the `moduleIds` claim to `AccessTokenPayload` and `moduleScopeOf(payload)`: the modules a session sees come
from its token (every module with `accessAll`; else only `moduleIds`, none without them). Use it with
`canAccessModule` and `resolveModuleFilter`.

2.0.0 removes the role helpers; nothing decides by role anymore:
- `roles.PARTIAL_ADMIN`: the template is retired. `roles` keeps the other keys.
- `getHigherRole` and its role scores: check permissions by key instead (`hasPermission`, `authorize`, policies).
- `STAFF_ROLE_KEYS`: lrv-auth-service keeps its own list. `CLIENT_VISIBLE_ROLE_KEYS` stays.
- the `legacyRoleGuard` option of `policy.authenticated`, `policy.self` and `policy.permissions`, and its
  `[legacy:...]` mark in `describePolicy`: drop the option from the policies and the mark from the coverage snapshots.

A TypeScript consumer that still uses any of them stops compiling until it drops it; in JavaScript `roles.PARTIAL_ADMIN`
and `STAFF_ROLE_KEYS` are `undefined` and `getHigherRole` is not a function, so remove those uses before moving to
2.0.0. `resolveCompanyScope` and the other scope helpers keep `allowedCompanyIds`.

3.0.0 removes the membership version comparison and the retired role keys:
- no service compares the membership version, so the reader and the comparison are gone: `getMembershipVersion`
  (option of `withAccessTokenChecks` and `findTokenRejectionReason`), `MembershipVersionReader`, `noMembershipVersion`,
  `isTokenOutdated`, `DEFAULT_MEMBERSHIP_VERSION` and `TOKEN_OUTDATED_REASON`. A user token still needs a numeric
  `mv` (`missingMembershipVersion`); a permission change reaches the services when the token is renewed.
  `findTokenRejectionReason(accessToken, options)` no longer takes the payload.
- `AccessTokenPayload` declares `dateToChangePassword` and no longer `active`, which lrv-auth-service does not sign.
- `DEFAULT_ACCESS_TOKEN_RULES` is fixed: the checks always compare with it, so lrv-auth-service must sign with it
  (import it, do not copy it).
- the boot rejects two self rules that let calls through without the permission: `self: { from: 'token' }` as the
  exception of `policy.permissions` on an Express route (use `policy.self({ from: 'token' })` or
  `policy.authenticated()`), and self from `data` on a Feathers update or patch.
- `roles.FINANCE` and `roles.SALES_MANAGER`: the templates are retired. In JavaScript they are `undefined`, so remove
  their uses before moving to this version.
- `MODULE_RESTRICTED_ROLE_KEYS`: the templates limited to the modules assigned to their users.
- the errors share the base `FeathersLikeError`; their shape does not change.
- Nest (`lrv-commons/dist/nest`): `PolicyAccessGuard`, `AccessPolicy`, `ROUTE_POLICY_KEY` and
  `assertPolicyPermissions` replace `PermissionsGuard`, which no service used. A service extends the guard with its
  `authenticate` and, if it needs them, `validateSession` and `forbidden`:

```ts
@Injectable()
export class AccessGuard extends PolicyAccessGuard {
  constructor(reflector: Reflector, private readonly jwtService: JwtService) { super(reflector); }

  protected async authenticate(context: ExecutionContext) {
    // verify the token, run findTokenRejectionReason, leave the claims on the request and return them
  }
}
```

Install it pinned to a tag or commit, not to the default branch.

# README #

This README would normally document whatever steps are necessary to get your application up and running.

### What is this repository for? ###

* Quick summary
* Version
* [Learn Markdown](https://bitbucket.org/tutorials/markdowndemo)

### How do I get set up? ###

* Summary of set up
* Configuration
* Dependencies
* Database configuration
* How to run tests
* Deployment instructions

### Contribution guidelines ###

* Writing tests
* Code review
* Other guidelines

### Who do I talk to? ###

* Repo owner or admin
* Other community or team contact