import { roles } from '../commons';

import * as roleTemplates from './role-templates';

const { CLIENT_VISIBLE_ROLE_KEYS } = roleTemplates;

// Where the list comes from, in lrv-auth-service: src/authorization/authorization.constants.ts. withTemplateMetadata
// (src/roles/roles.service.ts) sets `visibleToClients` on the templates of src/boot/data/roles.ts from it.
// A change there has to be made here too, and the other way around.
describe('role template lists', () => {
  it('lists the templates company admins can assign (visibleToClients)', () => {
    expect(CLIENT_VISIBLE_ROLE_KEYS).toEqual(['CLIENT_MANAGER', 'CLIENT_OPERATOR', 'PARAMETERIST']);
  });

  it('only lists known roles', () => {
    expect(Object.values(roles)).toEqual(expect.arrayContaining([...CLIENT_VISIBLE_ROLE_KEYS]));
  });

  it('leaves the owner template out', () => {
    expect(CLIENT_VISIBLE_ROLE_KEYS).not.toContain(roles.CLIENT_OWNER);
  });

  it('does not export the list of the LarvIA team templates: lrv-auth-service keeps its own', () => {
    expect(roleTemplates).not.toHaveProperty('STAFF_ROLE_KEYS');
  });

  it('cannot be changed at runtime', () => {
    expect(Object.isFrozen(CLIENT_VISIBLE_ROLE_KEYS)).toBe(true);
  });

  it('is read-only for the compiler too', () => {
    // @ts-expect-error the list is read-only
    expect(() => CLIENT_VISIBLE_ROLE_KEYS.push(roles.CLIENT_OWNER)).toThrow(TypeError);
  });
});
