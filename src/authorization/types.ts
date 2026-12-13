/** A permission is `modelName:action`, for example `stockings:create` or `stockings:download-report`. */
export type PermissionKey = string;

/**
 * `permissions` claim of the access token issued by lrv-auth-service: model name → actions joined by `:`.
 * Example: `{ stockings: 'find:get:create', analysis: 'find' }`.
 */
export type PermissionsMap = Record<string, string>;

export interface TokenActor {
  /** Id of the LarvIA user who is impersonating the token owner. */
  sub: string;
  expiresAtMs: number;
}

/**
 * Claims of the access token. `roles`, `permissions` and `companyId` keep their original format because the
 * services already read them; `accessAll`, `moduleIds`, `isOwner`, `internal`, `mv` and `act` carry the
 * permissions by company.
 */
export interface AccessTokenPayload {
  sub: string;
  /** Company the session works on (chosen at login or when switching company). */
  companyId: string;
  /** Key of the role template of the membership. Do not use it to authorize. */
  roles: string[];
  /** Effective permissions of the user in the active company. */
  permissions: PermissionsMap;
  /** The membership sees every unit, module and container of the company, including future ones. */
  accessAll?: boolean;
  /** Modules the membership sees when it does not see them all (empty with `accessAll`). */
  moduleIds?: string[];
  isOwner?: boolean;
  /** LarvIA staff session (membership in the LarvIA company). */
  internal?: boolean;
  /**
   * Membership version. The checks only require it to be a number (a token of the current lrv-auth-service); no
   * service compares it, so a permission change reaches the services when the token is renewed.
   */
  mv?: number;
  act?: TokenActor;
  email?: string;
  firstName?: string;
  lastName?: string;
  language?: string;
  /** When the user must change the password (an ISO date), or null when there is no date. */
  dateToChangePassword?: string | null;
  iat?: number;
  exp?: number;
}

/** Units/modules/containers a membership can see in its company. */
export interface ModuleScope {
  accessAll: boolean;
  moduleIds: string[];
}
