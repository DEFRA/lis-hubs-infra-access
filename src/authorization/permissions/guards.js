/** @import { Boom as BoomError } from '@hapi/boom' */
/** @import { Request } from '@hapi/hapi' */
/** @import { Permission } from './permissions.js' */
import Boom from '@hapi/boom'
import { logger } from '@defra/lis-hubs-infra-core'
import { hasPermission } from './checks.js'

/**
 * Creates a Hapi pre-handler that demands a specific permission.
 * Returns a Boom 403 if the permission is not granted, so a host app's
 * own onPreResponse error handling can render it consistently.
 * @param {object} [params={}] - Permission demand parameters.
 * @param {Permission} [params.permission] - The LIS permission to demand.
 * @param {Function} [params.getCph] - Optional function to extract CPH scope from the request.
 * @returns {Function} A Hapi pre-handler function that enforces the permission.
 * @throws {Error} If no permission is provided.
 */
export function demandPermission({ permission, getCph } = {}) {
  if (typeof permission !== 'string' || permission.length === 0) {
    throw new Error('A permission demand requires a permission')
  }

  return function permissionDemand(request, h) {
    const cph = getCph?.(request)
    const user = request.auth?.credentials?.user

    if (hasPermission(user, { permission, cph })) {
      return h.continue
    }

    return refusePermission(request)
  }
}

/**
 * Refuses a request that lacks a permission: logs a warning with the method,
 * path and status (the shared logger adds the trace id) and returns a 403.
 * Logs no user details or query string.
 * @param {Request} request - The refused request.
 * @returns {BoomError} A Boom 403.
 */
export function refusePermission(request) {
  logger.warn(
    {
      http: {
        request: { method: request.method },
        response: { status_code: 403 }
      },
      url: { path: request.path }
    },
    'Permission refused'
  )

  return Boom.forbidden()
}
