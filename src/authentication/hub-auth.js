import Boom from '@hapi/boom'
import { logger, requestContext } from '@defra/lis-hubs-infra-core'
import { HUBS } from '@defra/lis-hubs-infra-registry'

import {
  clearCsrfToken,
  clearHubJwt,
  getHubAuthSession,
  getHubJwt,
  setHubAuthSession,
  setHubJwt
} from './session.js'
import {
  CSRF_PLUGIN_NAME,
  SIGN_OUT_PATH,
  allowSignOutFormAction,
  createSignOutRoutes
} from './sign-out.js'
import {
  getReturnUrlFromRequest,
  issueHubJwt,
  sanitizeReturnUrl
} from './tokens/index.js'
import { USER_TOKEN } from './user-token.js'
import { getAuthorizedSpecies } from '../authorization/modules/species.js'
import { hydrateAuthorization } from '../authorization/permissions/hydrate.js'

export const HUB_AUTH_STRATEGY = 'lis-hub-session'

const ServiceUnavailable = 503
const Forbidden = 403

const DEFAULT_NOT_AUTHORISED_PATH = '/auth/not-authorised'

// RFC 6749 section 4.1.2.1 and OIDC Core section 3.1.2.6
const KNOWN_IDP_ERRORS = new Set([
  'invalid_request',
  'unauthorized_client',
  'access_denied',
  'unsupported_response_type',
  'invalid_scope',
  'server_error',
  'temporarily_unavailable',
  'interaction_required',
  'login_required',
  'account_selection_required',
  'consent_required',
  'invalid_request_uri',
  'invalid_request_object',
  'request_not_supported',
  'request_uri_not_supported',
  'registration_not_supported'
])
const PROVIDER_CODE_PATTERN = /\b(AAD(?:B2C|STS)\d+)\b/

function toKnownIdpError(value) {
  return typeof value === 'string' && KNOWN_IDP_ERRORS.has(value)
    ? value
    : 'unknown'
}

function toProviderCode(description) {
  if (typeof description !== 'string') {
    return undefined
  }

  const [, providerCode] = PROVIDER_CODE_PATTERN.exec(description) ?? []

  return providerCode
}

function createIdpError(query) {
  const idpError = toKnownIdpError(query.error)
  const providerCode = toProviderCode(query.error_description)
  const suffix = providerCode ? ` (${providerCode})` : ''

  return Boom.badRequest(`Identity provider returned ${idpError}${suffix}`)
}

/**
 * Builds the shared response for a hub-level refusal. Authentication and
 * authorisation are kept apart: the user stays signed in to the hub, but no
 * spoke JWT is held in their session and they land on the not-authorised page, which offers
 * Sign out. A refused sign-in stores its session flagged `refused` so every
 * later request is sent to the same page until a re-check readmits it.
 *
 * @param {object} options
 * @param {string} options.notAuthorisedPath - Hub path the user lands on.
 * @returns {(request: object, h: object, authSession?: object) => object} Returns the redirect.
 */
function createRefuseAccess({ notAuthorisedPath }) {
  return function refuseAccess(request, h, authSession) {
    if (authSession) {
      setHubAuthSession(request, { ...authSession, refused: true })
    }

    clearHubJwt(request)

    return h.redirect(notAuthorisedPath)
  }
}

function isRefusedSession(authSession) {
  return authSession?.refused === true
}

/**
 * Builds the re-check run on each request of a refused session, so a user
 * granted access after being refused (e.g. added to an allow-list) gets in
 * without signing out and in. The stored identity is resolved again with no
 * access token; if it is no longer denied and passes the hub-wide rule, the
 * session is stored without `refused` and a hub JWT is issued. The CSRF token
 * is kept: it is the same sign-in.
 *
 * @param {object} options
 * @param {Function} options.resolveAuthSession - The hub's `resolveAuthSession`.
 * @param {(authSession: object, request: object) => boolean | Promise<boolean>} options.isAuthorized - The hub-wide rule.
 * @param {Function} options.getHubJwtConfig - Function that returns JWT configuration.
 * @returns {(request: object) => Promise<boolean>} Resolves true when the session was readmitted.
 */
function createReadmitRefusedSession({
  resolveAuthSession,
  isAuthorized,
  getHubJwtConfig
}) {
  return async function readmit(request) {
    const storedSession = getHubAuthSession(request)

    // Nothing stored to re-check, e.g. credentials injected in a test.
    if (!storedSession) {
      return false
    }

    const { refused, ...authSession } = storedSession
    const authorization = await resolveAuthSession({
      user: authSession,
      authSession,
      accessToken: null
    })

    if (authorization?.denied) {
      return false
    }

    const enrichedAuthSession = { ...authSession, ...authorization }

    if (!(await isAuthorized(enrichedAuthSession, request))) {
      return false
    }

    setHubAuthSession(request, enrichedAuthSession)
    setHubJwt(
      request,
      await issueHubJwt(enrichedAuthSession, getHubJwtConfig())
    )
    logger.info('Refused session readmitted without a new sign-in')

    return true
  }
}

function createLoginController({
  getHubJwtConfig,
  providerId,
  buildAuthorizationUrl,
  notAuthorisedPath,
  isAuthorized,
  refuseAccess
}) {
  return {
    options: {
      auth: false
    },
    async handler(request, h) {
      const authSession = getHubAuthSession(request)
      const returnUrl = getReturnUrlFromRequest(request)

      if (isRefusedSession(authSession)) {
        return h.redirect(notAuthorisedPath)
      }

      // A JWT is only ever issued to an authorised session: this route is
      // auth: false, so the onPostAuth hook does not guard it.
      if (authSession) {
        if (!(await isAuthorized(authSession, request))) {
          return refuseAccess(request, h)
        }

        setHubJwt(request, await issueHubJwt(authSession, getHubJwtConfig()))

        return h.redirect(returnUrl)
      }

      const resolvedProviderId =
        typeof providerId === 'function' ? providerId() : providerId
      let authorizationUrl

      try {
        authorizationUrl = await buildAuthorizationUrl(
          request,
          resolvedProviderId
        )
      } catch (error) {
        const cause =
          error?.cause?.message ?? error?.cause?.code ?? error?.cause
        logger.error(
          error,
          `Failed to build OIDC authorization URL [cause=${cause}]`
        )

        return h
          .response(
            'Authentication is not available. Check the hub OIDC configuration.'
          )
          .code(ServiceUnavailable)
      }

      return h.redirect(authorizationUrl)
    }
  }
}

function createCallbackController({
  getHubJwtConfig,
  completeAuthorizationCodeGrant,
  resolveAuthSession,
  refuseAccess,
  isAuthorized,
  loginPath
}) {
  return {
    options: {
      auth: false
    },
    async handler(request, h) {
      if (request.query?.error) {
        throw createIdpError(request.query)
      }

      const grant = await completeAuthorizationCodeGrant(request)

      // A replayed identity provider page (e.g. browser back button after
      // signing in) returns a state the hub no longer holds. Restarting
      // login sends an already-authenticated user straight on and gives
      // anyone else a fresh flow, instead of failing the callback.
      if (grant?.stale) {
        return h.redirect(loginPath)
      }

      const { user, authSession, accessToken, returnUrl } = grant

      // A new sign-in gets a new CSRF token, whatever the session held.
      clearCsrfToken(request)

      const authorization = await resolveAuthSession({
        user,
        authSession,
        accessToken
      })

      // The hub refused this identity (e.g. not on an allow-list): the user
      // stays signed in to the hub so they can sign out from the
      // not-authorised page, but the session is stored flagged refused and no
      // JWT is issued, so no spoke is reachable.
      if (authorization?.denied) {
        return refuseAccess(request, h, authSession)
      }

      const enrichedAuthSession = {
        ...authSession,
        ...authorization
      }

      setHubAuthSession(request, enrichedAuthSession)

      // The hub-wide rule runs before the JWT is minted, so a user it refuses
      // never reaches a spoke, and lands on the not-authorised page signed in.
      if (!(await isAuthorized(enrichedAuthSession, request))) {
        return refuseAccess(request, h)
      }

      setHubJwt(
        request,
        await issueHubJwt(enrichedAuthSession, getHubJwtConfig())
      )

      return h.redirect(returnUrl)
    }
  }
}

function createNotAuthorisedRoute({ path, loginPath }) {
  return {
    method: 'GET',
    path,
    options: {
      auth: { mode: 'try' }
    },
    handler(request, h) {
      // The view comes from @defra/lis-infra-ui-services, which every hub
      // registers. A signed-in visitor is offered Sign out, anyone else Sign in.
      const action = request.auth.isAuthenticated
        ? { signOutHref: SIGN_OUT_PATH }
        : { signInHref: loginPath }

      return h
        .view('error/not-authorised', {
          pageTitle: 'Sorry, you are not authorised to view this page',
          ...action
        })
        .code(Forbidden)
    }
  }
}

/**
 * Builds the login and `/sso` routes, `POST /signout`, its `GET /signout`
 * confirmation and `GET /auth/logout`, which redirects to it (all
 * `auth: false`), plus the
 * shared not-authorised route when the hub uses the default not-authorised
 * path.
 *
 * @param {object} options - `createHubAuth` options, minus `pluginName` and `authorize`.
 * @param {Function} options.refuseAccess - Shared hub-level refusal response.
 * @param {boolean} options.registerNotAuthorisedRoute - Whether to register the shared not-authorised route.
 * @returns {(server: object) => void} Registers the routes on a server.
 */
function createHubAuthRegistration(options) {
  const {
    getHubJwtConfig,
    resolveAuthSession,
    buildAuthorizationUrl,
    completeAuthorizationCodeGrant,
    buildLogoutUrl,
    getLogoutOrigins,
    loginRoutes,
    notAuthorisedPath,
    registerNotAuthorisedRoute,
    refuseAccess,
    isAuthorized
  } = options
  const loginPath = loginRoutes[0].path
  const callbackController = createCallbackController({
    getHubJwtConfig,
    completeAuthorizationCodeGrant,
    resolveAuthSession,
    refuseAccess,
    isAuthorized,
    loginPath
  })
  const routes = [
    ...loginRoutes.map(({ path, providerId }) => ({
      method: 'GET',
      path,
      ...createLoginController({
        getHubJwtConfig,
        providerId,
        buildAuthorizationUrl,
        notAuthorisedPath,
        isAuthorized,
        refuseAccess
      })
    })),
    {
      method: 'GET',
      path: '/sso',
      ...callbackController
    },
    ...createSignOutRoutes({ buildLogoutUrl, getLogoutOrigins }),
    ...(registerNotAuthorisedRoute
      ? [createNotAuthorisedRoute({ path: notAuthorisedPath, loginPath })]
      : [])
  ]

  return (server) => {
    server.route(routes)
  }
}

function createHubSessionScheme({ loginPath, caller }) {
  return () => ({
    authenticate(request, h) {
      const authSession = getHubAuthSession(request)

      if (authSession) {
        const hubJwt = getHubJwt(request)
        if (
          !isRefusedSession(authSession) &&
          typeof hubJwt === 'string' &&
          hubJwt
        ) {
          requestContext.set(USER_TOKEN, hubJwt)
        }

        const user = hydrateAuthorization(authSession)

        return h.authenticated({
          credentials: {
            user,
            authorizedSpecies: getAuthorizedSpecies(user),
            caller,
            ...(isRefusedSession(authSession) ? { refused: true } : {})
          }
        })
      }

      if (request.auth.mode === 'required') {
        const returnUrl = encodeURIComponent(
          `${request.path}${request.url.search}`
        )

        return h.redirect(`${loginPath}?returnUrl=${returnUrl}`).takeover()
      }

      return h.unauthenticated(Boom.unauthorized(null, HUB_AUTH_STRATEGY))
    }
  })
}

/**
 * Builds the onPostAuth hook guarding every authenticated request. A refused
 * session is re-checked first: if readmitted, a GET is redirected to the same
 * URL (the not-authorised page and any other method to `/`); otherwise it is
 * sent to the not-authorised page. Any other session gets the hub-wide rule.
 *
 * @param {object} options
 * @param {string} options.landingPath - The not-authorised path.
 * @param {Function} [options.authorize] - Optional hub-wide rule.
 * @param {(request: object) => Promise<boolean>} options.readmit - Re-check for a refused session.
 * @param {Function} options.refuseAccess - Shared hub-level refusal response.
 * @returns {(request: object, h: object) => Promise<object|symbol>} The hook.
 */
function createHubAuthGuard({ landingPath, authorize, readmit, refuseAccess }) {
  return async (request, h) => {
    if (!request.auth.isAuthenticated) {
      return h.continue
    }

    const { user, refused } = request.auth.credentials

    if (refused) {
      if (await readmit(request)) {
        const target =
          request.method === 'get' && request.path !== landingPath
            ? sanitizeReturnUrl(`${request.path}${request.url.search}`)
            : '/'

        return h.redirect(target).takeover()
      }

      return request.path === landingPath
        ? h.continue
        : refuseAccess(request, h).takeover()
    }

    if (request.path === landingPath) {
      return h.continue
    }

    if (authorize && !(await authorize(user, request))) {
      return refuseAccess(request, h).takeover()
    }

    return h.continue
  }
}

/**
 * Creates a Hapi plugin for hub authentication built on a Hapi auth scheme.
 *
 * Registers the login and `/sso` routes, `POST /signout`, which signs the user
 * out, `GET /signout`, which asks a signed-in user to confirm and sends anyone
 * else home, and `GET /auth/logout`, which redirects to it (all
 * `auth: false`), the shared not-authorised route
 * (`auth: { mode: 'try' }`, unless the hub sets its own `notAuthorisedPath`), and the
 * `lis-hub-session` scheme and
 * strategy, made the server's default. Signed-out requests to `required`
 * routes redirect to the first login route with a `returnUrl`; `try` routes
 * run unauthenticated. Identity is on `request.auth.credentials`
 * (`{ user, authorizedSpecies, caller }`), where `caller` is the hub's own
 * service name (`lis-hubs-<hubId>`) so views and handlers can read which hub
 * a request belongs to the same way in a hub as in a spoke.
 *
 * The hub JWT minted at sign-in is held in the hub's yar session (read it with
 * `getHubJwt`), so the browser only carries the session cookie; the hub's
 * proxy sends it to spokes in the `x-lis-jwt-assertion` header. On each
 * authenticated request it is also put in the infra-core request context
 * (`requestContext.get('user_token')`), so register `requestContext.plugin` on the
 * server.
 *
 * `POST /signout` relies on the hub registering `csrfPlugin` from
 * `@defra/lis-infra-ui-services/csrf` with `{ tokenSource: 'session' }`,
 * declared as a plugin dependency, so the server fails to start without it. A
 * successful sign-in clears the session's CSRF token, so a new one is issued.
 *
 * @param {object} options - Plugin configuration options.
 * @param {string} [options.pluginName='auth'] - Name of the plugin.
 * @param {string} options.hubId - Registry id of this hub: 'front-office' or 'back-office'.
 * @param {Function} options.getHubJwtConfig - Function that returns JWT configuration.
 * @param {Function} options.resolveAuthSession - Function to resolve and enrich auth session with authorization data. Also called on each request of a refused session, with `user` set to the stored session's identity fields and `accessToken` null; returning anything but `{ denied: true }` readmits the session.
 * @param {Function} options.buildAuthorizationUrl - Function to build OIDC authorization URL.
 * @param {Function} options.completeAuthorizationCodeGrant - Function to complete OIDC authorization code flow.
 * @param {Function} options.buildLogoutUrl - Function to build logout URL.
 * @param {Function} options.getLogoutOrigins - The OIDC client's, giving the origins a sign-out redirects through, which the sign-out page's CSP form-action allows.
 * @param {Array<{path: string, providerId: string|Function}>} options.loginRoutes - Login route configurations; the first is where signed-out users are sent.
 * @param {string} [options.notAuthorisedPath='/auth/not-authorised'] - Where a user lands after a hub-level refusal (`resolveAuthSession` returning `{ denied: true }`, or `authorize` returning `false`). They stay signed in to the hub, with no spoke JWT, and every other authenticated request is redirected here until they sign out. The default path is registered by this plugin with `auth: try` and renders the `error/not-authorised` view with a 403, offering Sign out to a signed-in visitor and Sign in (to the first login route) to anyone else. A hub that sets its own path registers that route itself and should do the same.
 * @param {(user: object, request: object) => boolean | Promise<boolean>} [options.authorize] - Optional hub-wide rule for authenticated requests; `false` redirects the user to `notAuthorisedPath` without signing them out.
 * @returns {{plugin: {name: string, register: Function}}} Hapi plugin object with registration function.
 */
export function createHubAuth({
  pluginName = 'auth',
  hubId,
  authorize,
  notAuthorisedPath,
  ...options
}) {
  if (!HUBS.includes(hubId)) {
    throw new Error(`createHubAuth() requires a hubId of ${HUBS.join(' or ')}`)
  }

  if ('accessDeniedPath' in options) {
    throw new TypeError(
      'createHubAuth() accessDeniedPath was renamed to notAuthorisedPath'
    )
  }

  if (typeof options.getLogoutOrigins !== 'function') {
    throw new TypeError(
      "createHubAuth() requires getLogoutOrigins, the OIDC client's, for the sign-out page's CSP"
    )
  }

  if (
    notAuthorisedPath !== undefined &&
    !(
      typeof notAuthorisedPath === 'string' &&
      notAuthorisedPath.startsWith('/') &&
      !notAuthorisedPath.startsWith('//')
    )
  ) {
    throw new TypeError(
      "createHubAuth() requires notAuthorisedPath to be a hub path starting with '/'"
    )
  }

  const landingPath = notAuthorisedPath ?? DEFAULT_NOT_AUTHORISED_PATH
  const refuseAccess = createRefuseAccess({ notAuthorisedPath: landingPath })
  // The hub-wide rule, applied wherever a JWT is issued and on every
  // authenticated request. Without a rule every signed-in user is authorised.
  const isAuthorized = (authSession, request) =>
    !authorize || authorize(hydrateAuthorization(authSession), request)
  const register = createHubAuthRegistration({
    ...options,
    notAuthorisedPath: landingPath,
    registerNotAuthorisedRoute: notAuthorisedPath === undefined,
    refuseAccess,
    isAuthorized
  })
  const readmit = createReadmitRefusedSession({
    resolveAuthSession: options.resolveAuthSession,
    isAuthorized,
    getHubJwtConfig: options.getHubJwtConfig
  })
  const loginPath = options.loginRoutes[0].path
  const caller = `lis-hubs-${hubId}`

  return {
    plugin: {
      name: pluginName,
      register(server) {
        server.auth.scheme(
          HUB_AUTH_STRATEGY,
          createHubSessionScheme({ loginPath, caller })
        )
        server.auth.strategy(HUB_AUTH_STRATEGY, HUB_AUTH_STRATEGY)
        server.auth.default(HUB_AUTH_STRATEGY)

        // POST /signout is protected only by the CSRF plugin, so a hub that
        // has not registered it fails at start rather than exposing it.
        server.dependency(CSRF_PLUGIN_NAME)

        register(server)
        allowSignOutFormAction(server)

        server.ext(
          'onPostAuth',
          createHubAuthGuard({ landingPath, authorize, readmit, refuseAccess })
        )
      }
    }
  }
}
