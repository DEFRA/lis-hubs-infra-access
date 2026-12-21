/** @import { PermissionRequirement } from '../authorization/permissions/requirement.js' */
import Boom from '@hapi/boom'
import {
  JWT_ASSERTION_HEADER,
  requestContext
} from '@defra/lis-hubs-infra-core'

import { refusePermission } from '../authorization/permissions/guards.js'
import { hydrateAuthorization } from '../authorization/permissions/hydrate.js'
import {
  meetsPermissionRequirement,
  parsePermissionRequirement
} from '../authorization/permissions/requirement.js'
import { logInvalidServiceToken, logMissingServiceToken } from './logging.js'
import { createServiceTokenVerifier } from './service-token/verifier.js'
import { getSpokeAccessMode, getSpokeById } from './tokens/access-mode.js'
import {
  getAuthorizationBearerToken,
  getHubJwtPayloadFromRequest
} from './tokens/jwt.js'
import {
  buildHubLoginUrl,
  buildMicrositeReturnUrl,
  resolveHubOrigin
} from './tokens/urls.js'
import { USER_TOKEN } from './user-token.js'

export const SPOKE_AUTH_STRATEGY = 'lis-spoke'

const UNAUTHORIZED = 401

function rejectService(h) {
  return h
    .response({ message: 'Service authentication required' })
    .code(UNAUTHORIZED)
    .takeover()
}

function createCallerVerifier(audience) {
  const verifier = createServiceTokenVerifier({ audience })

  return async (request) => {
    const token = getAuthorizationBearerToken(request)

    if (!token) {
      logMissingServiceToken(request)
      return null
    }

    try {
      const { serviceName } = await verifier.verify(token)
      return serviceName
    } catch (error) {
      logInvalidServiceToken(error)
      return null
    }
  }
}

function createAuthenticate({
  verifyCaller,
  isPublic,
  hubOrigins,
  port,
  basePath,
  secret,
  audience
}) {
  return async (request, h) => {
    const caller = await verifyCaller(request)

    if (!caller) {
      return rejectService(h)
    }

    const payload = await getHubJwtPayloadFromRequest(request, {
      secret,
      issuer: hubOrigins,
      audience
    })

    if (!payload && !isPublic) {
      if (request.auth.mode === 'required') {
        const loginUrl = buildHubLoginUrl({
          hubOrigin: resolveHubOrigin(request, hubOrigins),
          returnUrl: buildMicrositeReturnUrl(request, { port, basePath })
        })

        return h.redirect(loginUrl).takeover()
      }

      return h.unauthenticated(Boom.unauthorized(null, SPOKE_AUTH_STRATEGY))
    }

    if (payload) {
      requestContext.set(USER_TOKEN, request.headers[JWT_ASSERTION_HEADER])
    }

    const user = payload ? hydrateAuthorization(payload) : null

    return h.authenticated({ credentials: { user, caller } })
  }
}

function createAccessCheck({ isPublic, requirement, authorize }) {
  return async (request, h) => {
    if (!request.auth.isAuthenticated) {
      return h.continue
    }

    const { user } = request.auth.credentials

    if (!isPublic && !meetsPermissionRequirement(user, requirement)) {
      return refusePermission(request)
    }

    if (authorize && !(await authorize(user, request))) {
      return refusePermission(request)
    }

    return h.continue
  }
}

/**
 * Creates a Hapi plugin that registers the `lis-spoke` auth scheme as the
 * server's default strategy. Every authenticated request needs a valid hub
 * service token (`Authorization: Bearer`) and, unless the spoke is public, a
 * valid hub JWT in the `x-lis-jwt-assertion` header set by the hub proxy. Routes opt out with `auth: false`, or accept signed-out
 * users with `auth: { mode: 'try' }` or `auth: { mode: 'optional' }`.
 *
 * The verified hub JWT is kept in the infra-core request context (requestContext.get('user_token')), so register
 * requestContext.plugin on the server.
 *
 * @param {object} options
 * @param {string} options.spokeId - Registry id of this spoke; the service token audience is the entry's serviceName.
 * @param {string[]} options.hubOrigins - Accepted hub JWT issuers; the first is the default login origin.
 * @param {number} options.port - Spoke port, used to build the login return URL.
 * @param {string} [options.basePath] - Spoke base path, used to build the login return URL.
 * @param {string} options.secret - Hub JWT signing secret.
 * @param {string} options.audience - Hub JWT audience.
 * @param {PermissionRequirement} options.permission - The permission a signed-in user must hold, on any holding, to reach the spoke.
 * @param {undefined} [options.moduleAccess] - Removed; passing it throws, naming `permission`.
 * @param {(user: object | null, request: object) => boolean | Promise<boolean>} [options.authorize] - Optional spoke-wide rule; `false` gives a 403.
 * @returns {{ plugin: { name: string, register: Function } }}
 */
export function createSpokeAuth({
  spokeId,
  hubOrigins,
  port,
  basePath,
  secret,
  audience,
  permission,
  moduleAccess,
  authorize
}) {
  const spoke = getSpokeById(spokeId)

  if (!spoke) {
    throw new Error(`Unable to resolve spoke configuration for ${spokeId}`)
  }

  if (typeof spoke.serviceName !== 'string' || !spoke.serviceName) {
    throw new Error(`Spoke ${spokeId} has no serviceName in the registry`)
  }

  if (moduleAccess !== undefined) {
    throw new Error(
      'createSpokeAuth no longer takes moduleAccess: pass permission, a permission string, { any: [...] } or { all: [...] }'
    )
  }

  const requirement = parsePermissionRequirement(permission)

  const isPublic = getSpokeAccessMode(spoke) === 'public'
  const authenticate = createAuthenticate({
    verifyCaller: createCallerVerifier(spoke.serviceName),
    isPublic,
    hubOrigins,
    port,
    basePath,
    secret,
    audience
  })
  const accessCheck = createAccessCheck({
    isPublic,
    requirement,
    authorize
  })

  return {
    plugin: {
      name: 'spokeAuth',
      register(server) {
        server.auth.scheme(SPOKE_AUTH_STRATEGY, () => ({ authenticate }))
        server.auth.strategy(SPOKE_AUTH_STRATEGY, SPOKE_AUTH_STRATEGY)
        server.auth.default(SPOKE_AUTH_STRATEGY)
        server.ext('onPostAuth', accessCheck)
      }
    }
  }
}
