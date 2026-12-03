import { roles } from '../commons';

// Same list as lrv-auth-service, which uses it for the seeded templates: change both together.

/** Templates company admins can assign to their users (`visibleToClients`). The owner template is not one of them. */
export const CLIENT_VISIBLE_ROLE_KEYS: readonly string[] = Object.freeze([roles.CLIENT_MANAGER, roles.CLIENT_OPERATOR, roles.PARAMETERIST]);
