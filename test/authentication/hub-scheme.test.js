import Hapi from '@hapi/hapi'
import { afterEach, describe, expect, test, vi } from 'vitest'

const { logger, setRequestContext } = vi.hoisted(() => ({
  logger: { error: vi.fn(), warn: vi.fn() },
  setRequestContext: vi.fn()
}))

vi.mock('@defra/lis-hubs-infra-core', () => ({
  logger,
  requestContext: { set: setRequestContext }
}))

import { createHubAuth } from '../../src/authentication/hub-auth.js'

const signedInSession = {
  sub: 'user-1',
  statements: [{ role: 'lis-role-caseworker', cphs: '*' }]
}

async function createServer(overrides = {}) {
  const server = Hapi.server()

  // Stands in for @hapi/yar: the test session comes from a header.
  server.ext('onRequest', (request, h) => {
    const session = request.headers['x-test-session']
    const values = new Map(
      session
        ? [
            ['hub-auth-session', JSON.parse(session)],
            ...(request.headers['x-test-no-jwt'] === '1'
              ? []
              : [['hub-jwt', 'previously-issued-jwt']])
          ]
        : []
    )
    request.yar = {
      get: (key) => values.get(key),
      set: (key, value) => values.set(key, value),
      clear: (key) => values.delete(key)
    }

    return h.continue
  })

  await server.register(
    createHubAuth({
      hubId: 'back-office',
      getHubJwtConfig: () => ({}),
      resolveAuthSession: async () => ({}),
      buildAuthorizationUrl: async () => 'https://identity.example/authorize',
      completeAuthorizationCodeGrant: async () => ({}),
      buildLogoutUrl: async () => 'https://identity.example/logout',
      getLogoutOrigins: async () => ['https://identity.example'],
      loginRoutes: [{ path: '/auth/login', providerId: 'entra' }],
      ...overrides
    })
  )

  const handler = (request) => ({
    credentials: request.auth.credentials,
    isAuthenticated: request.auth.isAuthenticated,
    hasLegacyFields:
      'hubAuth' in request.app || 'authorizedSpecies' in request.app
  })

  server.route([
    { method: 'GET', path: '/page', handler },
    {
      method: 'GET',
      path: '/',
      options: { auth: { mode: 'try' } },
      handler
    },
    {
      method: 'GET',
      path: '/optional',
      options: { auth: { mode: 'optional' } },
      handler
    }
  ])

  return server
}

function sessionHeaders(session = signedInSession) {
  return { 'x-test-session': JSON.stringify(session) }
}

afterEach(() => {
  vi.clearAllMocks()
})

describe('lis-hub-session scheme', () => {
  test('redirects signed-out users on required routes with a returnUrl', async () => {
    // Arrange
    const server = await createServer()

    // Act
    const response = await server.inject({ url: '/page?cph=10%2F081' })

    // Assert
    expect(server.auth.settings.default.strategies).toEqual(['lis-hub-session'])
    expect(response.statusCode).toBe(302)
    expect(response.headers.location).toBe(
      '/auth/login?returnUrl=%2Fpage%3Fcph%3D10%252F081'
    )
  })

  test('lets signed-out users through optional routes unauthenticated', async () => {
    // Arrange
    const server = await createServer()

    // Act
    const response = await server.inject({ url: '/optional' })

    // Assert
    expect(response.statusCode).toBe(200)
    expect(response.result.isAuthenticated).toBe(false)
  })

  test('lets signed-out users through try routes unauthenticated', async () => {
    // Arrange
    const server = await createServer()

    // Act
    const response = await server.inject({ url: '/' })

    // Assert
    expect(response.statusCode).toBe(200)
    expect(response.result.isAuthenticated).toBe(false)
    expect(response.result.hasLegacyFields).toBe(false)
  })

  test('authenticates signed-in users with hydrated credentials', async () => {
    // Arrange
    const server = await createServer()

    // Act
    const response = await server.inject({
      url: '/page',
      headers: sessionHeaders()
    })

    // Assert
    const { credentials } = response.result
    expect(response.statusCode).toBe(200)
    expect(credentials.user.sub).toBe('user-1')
    expect(credentials.user.statements[0].permissions).toContain(
      'lis-perm-cattle-read'
    )
    expect(
      credentials.authorizedSpecies.some(({ id }) => id === 'cattle')
    ).toBe(true)
    expect(credentials.caller).toBe('lis-hubs-back-office')
    expect(response.result.hasLegacyFields).toBe(false)
  })

  test('throws when no hubId is given', async () => {
    // Arrange
    const overrides = { hubId: undefined }

    // Act
    let server, error
    try {
      server = await createServer(overrides)
    } catch (e) {
      error = e
    }

    // Assert
    expect(server).toBeUndefined()
    expect(error.message).toBe(
      'createHubAuth() requires a hubId of front-office or back-office'
    )
  })

  test('throws when the hubId is not a registry hub', async () => {
    // Arrange
    const overrides = { hubId: 'cattle-home' }

    // Act
    let server, error
    try {
      server = await createServer(overrides)
    } catch (e) {
      error = e
    }

    // Assert
    expect(server).toBeUndefined()
    expect(error.message).toBe(
      'createHubAuth() requires a hubId of front-office or back-office'
    )
  })

  test('throws when the renamed accessDeniedPath option is given', async () => {
    // Arrange
    const overrides = { accessDeniedPath: '/auth/access-denied' }

    // Act
    let server, error
    try {
      server = await createServer(overrides)
    } catch (e) {
      error = e
    }

    // Assert
    expect(server).toBeUndefined()
    expect(error).toBeInstanceOf(TypeError)
    expect(error.message).toBe(
      'createHubAuth() accessDeniedPath was renamed to notAuthorisedPath'
    )
  })

  test.each([
    'https://evil.example/not-authorised',
    '//evil.example/not-authorised',
    'auth/not-authorised',
    '',
    42
  ])('throws when notAuthorisedPath is not a hub path (%s)', async (path) => {
    // Arrange
    const overrides = { notAuthorisedPath: path }

    // Act
    let server, error
    try {
      server = await createServer(overrides)
    } catch (e) {
      error = e
    }

    // Assert
    expect(server).toBeUndefined()
    expect(error).toBeInstanceOf(TypeError)
    expect(error.message).toBe(
      "createHubAuth() requires notAuthorisedPath to be a hub path starting with '/'"
    )
  })

  test('redirects to the not-authorised page without signing out when authorize returns false', async () => {
    // Arrange
    const authorize = vi.fn(async () => false)
    const buildLogoutUrl = vi.fn(async () => 'https://identity.example/logout')
    const server = await createServer({ authorize, buildLogoutUrl })

    // Act
    const response = await server.inject({
      url: '/page',
      headers: sessionHeaders()
    })

    // Assert
    expect(response.statusCode).toBe(302)
    expect(response.headers.location).toBe('/auth/not-authorised')
    expect(response.headers['set-cookie']).toBeUndefined()
    expect(response.request.yar.get('hub-jwt')).toBeUndefined()
    expect(buildLogoutUrl).not.toHaveBeenCalled()
    expect(response.request.yar.get('hub-auth-session')).toEqual(
      signedInSession
    )
    expect(authorize).toHaveBeenCalledWith(
      expect.objectContaining({ sub: 'user-1' }),
      expect.objectContaining({ path: '/page' })
    )
  })

  test('redirects to a custom not-authorised path when authorize returns false', async () => {
    // Arrange
    const server = await createServer({
      authorize: () => false,
      notAuthorisedPath: '/auth/access-denied'
    })

    // Act
    const response = await server.inject({
      url: '/page',
      headers: sessionHeaders()
    })

    // Assert
    expect(response.statusCode).toBe(302)
    expect(response.headers.location).toBe('/auth/access-denied')
  })

  test('redirects a refused session to the not-authorised page on required and try routes without running authorize', async () => {
    // Arrange
    const authorize = vi.fn(() => true)
    const server = await createServer({
      authorize,
      resolveAuthSession: async () => ({ denied: true })
    })
    const refusedSession = { sub: 'user-1', refused: true }

    // Act
    const pageResponse = await server.inject({
      url: '/page',
      headers: sessionHeaders(refusedSession)
    })
    const tryResponse = await server.inject({
      url: '/',
      headers: sessionHeaders(refusedSession)
    })

    // Assert
    expect(pageResponse.statusCode).toBe(302)
    expect(pageResponse.headers.location).toBe('/auth/not-authorised')
    expect(pageResponse.headers['set-cookie']).toBeUndefined()
    expect(pageResponse.request.yar.get('hub-jwt')).toBeUndefined()
    expect(tryResponse.statusCode).toBe(302)
    expect(tryResponse.headers.location).toBe('/auth/not-authorised')
    expect(authorize).not.toHaveBeenCalled()
  })

  test('renders the not-authorised view with sign out for a refused session', async () => {
    // Arrange
    const server = await createServer({
      resolveAuthSession: async () => ({ denied: true })
    })
    server.decorate('toolkit', 'view', function (template, context) {
      return this.response({ template, context })
    })

    // Act
    const response = await server.inject({
      url: '/auth/not-authorised',
      headers: sessionHeaders({ sub: 'user-1', refused: true })
    })

    // Assert
    expect(response.statusCode).toBe(403)
    expect(response.result).toEqual({
      template: 'error/not-authorised',
      context: {
        pageTitle: 'Sorry, you are not authorised to view this page',
        signOutHref: '/signout'
      }
    })
  })

  test('login does not issue a JWT to a signed-in session that authorize refuses', async () => {
    // Arrange
    const server = await createServer({ authorize: () => false })

    // Act
    const response = await server.inject({
      url: '/auth/login?returnUrl=/page',
      headers: sessionHeaders()
    })

    // Assert
    expect(response.statusCode).toBe(302)
    expect(response.headers.location).toBe('/auth/not-authorised')
    expect(response.headers['set-cookie']).toBeUndefined()
    expect(response.request.yar.get('hub-jwt')).toBeUndefined()
  })

  test('renders the not-authorised view with a 403 and sign out for a signed-in user without running authorize', async () => {
    // Arrange
    const authorize = vi.fn(() => false)
    const server = await createServer({ authorize })
    // Stands in for @hapi/vision and the ui-services error views.
    server.decorate('toolkit', 'view', function (template, context) {
      return this.response({ template, context })
    })

    // Act
    const response = await server.inject({
      url: '/auth/not-authorised',
      headers: sessionHeaders()
    })

    // Assert
    expect(response.statusCode).toBe(403)
    expect(response.result).toEqual({
      template: 'error/not-authorised',
      context: {
        pageTitle: 'Sorry, you are not authorised to view this page',
        signOutHref: '/signout'
      }
    })
    expect(authorize).not.toHaveBeenCalled()
  })

  test('renders the not-authorised view with sign in for a signed-out visitor', async () => {
    // Arrange
    const server = await createServer()
    server.decorate('toolkit', 'view', function (template, context) {
      return this.response({ template, context })
    })

    // Act
    const response = await server.inject({ url: '/auth/not-authorised' })

    // Assert
    expect(response.statusCode).toBe(403)
    expect(response.result.context).toEqual({
      pageTitle: 'Sorry, you are not authorised to view this page',
      signInHref: '/auth/login'
    })
  })

  test('allows the request when authorize returns true', async () => {
    // Arrange
    const server = await createServer({ authorize: () => true })

    // Act
    const response = await server.inject({
      url: '/page',
      headers: sessionHeaders()
    })

    // Assert
    expect(response.statusCode).toBe(200)
  })

  test('does not run authorize for signed-out try requests or auth: false routes', async () => {
    // Arrange
    const authorize = vi.fn(() => false)
    const server = await createServer({ authorize })

    // Act
    const tryResponse = await server.inject({ url: '/' })
    const signoutResponse = await server.inject({
      url: '/auth/logout',
      headers: sessionHeaders()
    })

    // Assert
    expect(tryResponse.statusCode).toBe(200)
    expect(signoutResponse.statusCode).toBe(302)
    expect(signoutResponse.headers.location).toBe('/signout')
    expect(authorize).not.toHaveBeenCalled()
  })

  test("stores the session's hub JWT in the request context for a signed-in user", async () => {
    // Arrange
    const server = await createServer()

    // Act
    const response = await server.inject({
      url: '/page',
      headers: sessionHeaders()
    })

    // Assert
    expect(response.statusCode).toBe(200)
    expect(setRequestContext).toHaveBeenCalledTimes(1)
    expect(setRequestContext).toHaveBeenCalledWith(
      'user_token',
      'previously-issued-jwt'
    )
  })

  test.each(['/page', '/', '/optional'])(
    'stores nothing for a signed-out visitor (%s)',
    async (url) => {
      // Arrange
      const server = await createServer()

      // Act
      await server.inject({ url })

      // Assert
      expect(setRequestContext).not.toHaveBeenCalled()
    }
  )

  test('stores nothing for a refused session', async () => {
    // Arrange
    const server = await createServer({
      resolveAuthSession: async () => ({ denied: true })
    })

    // Act
    const response = await server.inject({
      url: '/page',
      headers: sessionHeaders({ sub: 'user-1', refused: true })
    })

    // Assert
    expect(response.statusCode).toBe(302)
    expect(setRequestContext).not.toHaveBeenCalled()
  })

  test('stores nothing when the session holds no hub JWT', async () => {
    // Arrange
    const server = await createServer()

    // Act
    const response = await server.inject({
      url: '/page',
      headers: { ...sessionHeaders(), 'x-test-no-jwt': '1' }
    })

    // Assert
    expect(response.statusCode).toBe(200)
    expect(setRequestContext).not.toHaveBeenCalled()
  })

  test('stores nothing on auth: false routes', async () => {
    // Arrange
    const server = await createServer()

    // Act
    await server.inject({ url: '/auth/logout', headers: sessionHeaders() })

    // Assert
    expect(setRequestContext).not.toHaveBeenCalled()
  })

  test('the plugin lifecycle routes have auth: false and the not-authorised route tries auth', async () => {
    // Arrange
    const server = await createServer()

    // Act
    const routes = server
      .table()
      .filter(({ path }) => !['/', '/page', '/optional'].includes(path))
    const byRoute = Object.fromEntries(
      routes.map(({ method, path, settings }) => [
        `${method} ${path}`,
        settings.auth
      ])
    )

    // Assert
    expect(Object.keys(byRoute).sort()).toEqual([
      'get /auth/login',
      'get /auth/logout',
      'get /auth/not-authorised',
      'get /signout',
      'get /sso',
      'post /signout'
    ])
    expect(byRoute['get /auth/login']).toBe(false)
    expect(byRoute['get /auth/logout']).toBe(false)
    expect(byRoute['get /signout']).toBe(false)
    expect(byRoute['post /signout']).toBe(false)
    expect(byRoute['get /sso']).toBe(false)
    expect(byRoute['get /auth/not-authorised']).toMatchObject({ mode: 'try' })
  })
})
