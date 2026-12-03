import * as commons from './commons';

const { roles } = commons;

describe('roles', () => {
  it('lists the role template keys of lrv-auth-service', () => {
    expect(Object.values(roles).sort()).toEqual([
      'CLIENT_MANAGER', 'CLIENT_OPERATOR', 'CLIENT_OWNER', 'FINANCE', 'PARAMETERIST', 'SALES', 'SALES_MANAGER', 'SUPER_ADMIN',
      'TRADING',
    ]);
  });

  it.each(['TECHNICAL_SUPPORT', 'PARTIAL_ADMIN'])('does not list the retired %s', (key) => {
    expect(roles).not.toHaveProperty(key);
  });
});

describe('commons', () => {
  it('has no helper that ranks roles', () => {
    expect(commons).not.toHaveProperty('getHigherRole');
  });
});
