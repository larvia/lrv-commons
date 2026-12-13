import { roles } from '../commons';

// Services should import these lists instead of declaring their own; the web, which does not depend on this package,
// keeps a copy of MODULE_RESTRICTED_ROLE_KEYS.

/** Templates company admins can assign to their users (`visibleToClients`). The owner template is not one of them. */
export const CLIENT_VISIBLE_ROLE_KEYS: readonly string[] = Object.freeze([roles.CLIENT_MANAGER, roles.CLIENT_OPERATOR, roles.PARAMETERIST]);

/** Seeded templates whose users only see the modules assigned to them (`accessAll` false). */
export const MODULE_RESTRICTED_ROLE_KEYS: readonly string[] = Object.freeze([roles.CLIENT_MANAGER, roles.CLIENT_OPERATOR, roles.PARAMETERIST]);
