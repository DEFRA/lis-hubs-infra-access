/** @import { User } from './statements.js' */
import { getFlatPermissions } from './statements.js'

/**
 * A permission a user must hold: one permission string, any one of a list,
 * or every one of a list.
 * @typedef {string | { any: string[] } | { all: string[] }} PermissionRequirement
 */

/**
 * @typedef {object} ParsedPermissionRequirement
 * @property {'any' | 'all'} match - Whether one or every permission is needed
 * @property {string[]} permissions - The permissions to match exactly
 */

const INVALID_REQUIREMENT =
  'Invalid spoke permission: give a permission string, { any: [...] } or { all: [...] } with at least one permission string'

function isPermissionString(value) {
  return typeof value === 'string' && value.length > 0
}

function isPlainObject(value) {
  if (value === null || typeof value !== 'object') {
    return false
  }

  const prototype = Object.getPrototypeOf(value)

  return prototype === Object.prototype || prototype === null
}

/**
 * Validates a permission requirement and returns it in one shape.
 *
 * @param {PermissionRequirement} permission - The requirement to validate
 * @returns {ParsedPermissionRequirement} The validated requirement
 * @throws {Error} When the requirement is not a permission string, `{ any }` or `{ all }` with at least one permission string
 */
export function parsePermissionRequirement(permission) {
  if (isPermissionString(permission)) {
    return { match: 'all', permissions: [permission] }
  }

  if (!isPlainObject(permission)) {
    throw new Error(INVALID_REQUIREMENT)
  }

  const keys = Object.keys(permission)
  const [match] = keys
  const permissions = permission[match]

  if (
    keys.length !== 1 ||
    (match !== 'any' && match !== 'all') ||
    !Array.isArray(permissions) ||
    permissions.length === 0 ||
    !permissions.every(isPermissionString)
  ) {
    throw new Error(INVALID_REQUIREMENT)
  }

  return { match, permissions: [...permissions] }
}

/**
 * Checks a requirement against the permissions the user holds on any
 * holding, by exact string match.
 *
 * @param {User | null} user - Hydrated authorization object
 * @param {ParsedPermissionRequirement} requirement - From parsePermissionRequirement
 * @returns {boolean} True when the user meets the requirement
 */
export function meetsPermissionRequirement(user, requirement) {
  const held = new Set(getFlatPermissions(user))
  const isHeld = (permission) => held.has(permission)

  return requirement.match === 'any'
    ? requirement.permissions.some(isHeld)
    : requirement.permissions.every(isHeld)
}
