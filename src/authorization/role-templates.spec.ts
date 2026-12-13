import { roles } from '../commons';

import * as roleTemplates from './role-templates';

const { CLIENT_VISIBLE_ROLE_KEYS, MODULE_RESTRICTED_ROLE_KEYS } = roleTemplates;

// lrv-auth-service sets `visibleToClients` on the seeded templates from CLIENT_VISIBLE_ROLE_KEYS, and it and
// lrv-users-service limit to the assigned modules the templates of MODULE_RESTRICTED_ROLE_KEYS.
describe('role template lists', () => {
  it('lists the templates company admins can assign (visibleToClients)', () => {
    expect(CLIENT_VISIBLE_ROLE_KEYS).toEqual(['CLIENT_MANAGER', 'CLIENT_OPERATOR', 'PARAMETERIST']);
  });

  it('only lists known roles', () => {
    expect(Object.values(roles)).toEqual(expect.arrayContaining([...CLIENT_VISIBLE_ROLE_KEYS, ...MODULE_RESTRICTED_ROLE_KEYS]));
  });

  it('lists the templates limited to the modules assigned to their users', () => {
    expect(MODULE_RESTRICTED_ROLE_KEYS).toEqual(['CLIENT_MANAGER', 'CLIENT_OPERATOR', 'PARAMETERIST']);
  });

  it('never limits the owner template to some modules', () => {
    expect(MODULE_RESTRICTED_ROLE_KEYS).not.toContain(roles.CLIENT_OWNER);
  });

  it('leaves the owner template out', () => {
    expect(CLIENT_VISIBLE_ROLE_KEYS).not.toContain(roles.CLIENT_OWNER);
  });

  it('does not export the list of the LarvIA team templates: lrv-auth-service keeps its own', () => {
    expect(roleTemplates).not.toHaveProperty('STAFF_ROLE_KEYS');
  });

  it('cannot be changed at runtime', () => {
    expect(Object.isFrozen(CLIENT_VISIBLE_ROLE_KEYS)).toBe(true);
    expect(Object.isFrozen(MODULE_RESTRICTED_ROLE_KEYS)).toBe(true);
  });

  it('is read-only for the compiler too', () => {
    // @ts-expect-error the list is read-only
    expect(() => CLIENT_VISIBLE_ROLE_KEYS.push(roles.CLIENT_OWNER)).toThrow(TypeError);
  });
});
