import Hapi from '@hapi/hapi'
import { afterEach, describe, expect, test, vi } from 'vitest'

const { logger } = vi.hoisted(() => ({
  logger: {
    error: vi.fn(),
    warn: vi.fn(),
    info: vi.fn(),
    context: { set: vi.fn() }
  }
}))

vi.mock('@defra/lis-hubs-infra-core', () => ({
  logger,
  requestContext: { set: vi.fn() }
}))

import {
  createHubAuth,
  HUB_AUTH_STRATEGY
} from '../../src/authentication/hub-auth.js'
import { verifyHubJwt } from '../../src/authentication/tokens/jwt.js'

afterEach(() => {
  vi.clearAllMocks()
})

const jwtConfig = {
  secret: 'test-hub-secret-please-change-1234567890',
  issuer: 'http://localhost:3000',
  audience: 'livestock-spokes',
  ttlSeconds: 3600
}

describe('refused session re-check', () => {
  const refusedSession = {
    sub: 'user-1',
    email: 'user@example.com',
    idToken: 'id-token',
    refused: true
  }

  async function createServer(overrides = {}) {
    const values = new Map([
      ['hub-auth-session', refusedSession],
      ['lis-csrf-token', 'csrf-token']
    ])
    const server = Hapi.server()

    // Stands in for @hapi/yar and the CSRF plugin: one session kept across
    // requests, and POST /signout let through with the right token.
    await server.register([
      {
        name: 'session-stub',
        register(stubServer) {
          stubServer.ext('onRequest', (request, h) => {
            request.yar = {
              get: (key) => values.get(key),
              set: (key, value) => values.set(key, value),
              clear: (key) => values.delete(key),
              reset: () => values.clear()
            }

            return h.continue
          })
        }
      },
      {
        name: 'lis-csrf',
        register: () => {
          // Only its name is needed, for the plugin dependency.
        }
      },
      createHubAuth({
        hubId: 'front-office',
        getHubJwtConfig: () => jwtConfig,
        resolveAuthSession: async () => ({ denied: true }),
        buildAuthorizationUrl: async () => 'https://identity.example/authorize',
        completeAuthorizationCodeGrant: async () => ({}),
        buildLogoutUrl: async () => 'https://identity.example/logout',
        getLogoutOrigins: async () => ['https://identity.example'],
        loginRoutes: [{ path: '/auth/login', providerId: 'entra' }],
        ...overrides
      })
    ])
    server.decorate('toolkit', 'view', function (template) {
      return this.response({ template })
    })
    server.route([
      {
        method: 'GET',
        path: '/cattle',
        handler: (request) => ({ credentials: request.auth.credentials })
      },
      { method: 'POST', path: '/cattle', handler: () => 'posted' },
      {
        method: 'GET',
        path: '/{path*}',
        options: { auth: { mode: 'try' } },
        handler: () => 'not found'
      }
    ])
    await server.initialize()

    return { server, values }
  }

  test('keeps a refused session on the not-authorised page while resolveAuthSession still denies', async () => {
    // Arrange
    const { server, values } = await createServer()

    // Act
    const response = await server.inject({ url: '/auth/not-authorised' })

    // Assert
    expect(response.statusCode).toBe(403)
    expect(response.result.template).toBe('error/not-authorised')
    expect(values.get('hub-auth-session')).toEqual(refusedSession)
    expect(values.get('hub-jwt')).toBeUndefined()
  })

  test('redirects a still-refused session from another path to the not-authorised path', async () => {
    // Arrange
    const { server, values } = await createServer()

    // Act
    const response = await server.inject({ url: '/cattle' })

    // Assert
    expect(response.statusCode).toBe(302)
    expect(response.headers.location).toBe('/auth/not-authorised')
    expect(values.get('hub-auth-session')).toEqual(refusedSession)
    expect(values.get('hub-jwt')).toBeUndefined()
  })

  test('readmits a refused session on a GET to another path: stores the session without refused, issues the hub JWT and redirects to the same path and query', async () => {
    // Arrange
    const { server, values } = await createServer({
      resolveAuthSession: async () => ({
        statements: [{ role: 'lis-role-keeper', cphs: '*' }]
      })
    })

    // Act
    const response = await server.inject({ url: '/cattle?cph=10%2F081' })

    // Assert
    expect(response.statusCode).toBe(302)
    expect(response.headers.location).toBe('/cattle?cph=10%2F081')
    expect(values.get('hub-auth-session')).toEqual({
      sub: 'user-1',
      email: 'user@example.com',
      idToken: 'id-token',
      statements: [{ role: 'lis-role-keeper', cphs: '*' }]
    })
    const payload = await verifyHubJwt(values.get('hub-jwt'), jwtConfig)
    expect(payload).toMatchObject({ sub: 'user-1', email: 'user@example.com' })
    expect(values.get('lis-csrf-token')).toBe('csrf-token')
    expect(logger.info).toHaveBeenCalledWith(
      'Refused session readmitted without a new sign-in'
    )
  })

  test('redirects a readmitted GET to a protocol-relative path to / rather than off-site', async () => {
    // Arrange
    const { server } = await createServer({
      resolveAuthSession: async () => ({})
    })

    // Act
    const response = await server.inject({ url: '//evil.example/x?y=1' })

    // Assert
    expect(response.statusCode).toBe(302)
    expect(response.headers.location).toBe('/')
  })

  test('readmits a refused session on the not-authorised path and redirects to /', async () => {
    // Arrange
    const { server, values } = await createServer({
      resolveAuthSession: async () => ({})
    })

    // Act
    const response = await server.inject({ url: '/auth/not-authorised' })

    // Assert
    expect(response.statusCode).toBe(302)
    expect(response.headers.location).toBe('/')
    expect(values.get('hub-auth-session').refused).toBeUndefined()
    expect(values.get('hub-jwt')).toBeDefined()
  })

  test('redirects a readmitted POST to /', async () => {
    // Arrange
    const { server, values } = await createServer({
      resolveAuthSession: async () => ({})
    })

    // Act
    const response = await server.inject({ method: 'POST', url: '/cattle' })

    // Assert
    expect(response.statusCode).toBe(302)
    expect(response.headers.location).toBe('/')
    expect(values.get('hub-auth-session').refused).toBeUndefined()
  })

  test('calls resolveAuthSession with the stored identity and a null access token', async () => {
    // Arrange
    const resolveAuthSession = vi.fn(async () => ({ denied: true }))
    const { server } = await createServer({ resolveAuthSession })
    const { refused, ...identity } = refusedSession

    // Act
    await server.inject({ url: '/cattle' })

    // Assert
    expect(refused).toBe(true)
    expect(resolveAuthSession.mock.calls).toEqual([
      [{ user: identity, authSession: identity, accessToken: null }]
    ])
  })

  test('does not readmit when the hub-wide authorize rule refuses', async () => {
    // Arrange
    const authorize = vi.fn(async () => false)
    const { server, values } = await createServer({
      authorize,
      resolveAuthSession: async () => ({})
    })

    // Act
    const response = await server.inject({ url: '/cattle' })

    // Assert
    expect(authorize).toHaveBeenCalledTimes(1)
    expect(response.statusCode).toBe(302)
    expect(response.headers.location).toBe('/auth/not-authorised')
    expect(values.get('hub-auth-session')).toEqual(refusedSession)
    expect(values.get('hub-jwt')).toBeUndefined()
  })

  test('the request after readmission is authenticated without refused and reaches the route', async () => {
    // Arrange
    const resolveAuthSession = vi.fn(async () => ({}))
    const { server } = await createServer({ resolveAuthSession })
    await server.inject({ url: '/cattle' })

    // Act
    const response = await server.inject({ url: '/cattle' })

    // Assert
    expect(response.statusCode).toBe(200)
    expect(response.result.credentials.user.sub).toBe('user-1')
    expect(response.result.credentials.refused).toBeUndefined()
    expect(resolveAuthSession).toHaveBeenCalledTimes(1)
  })

  test('keeps refused credentials with no stored session refused without calling resolveAuthSession', async () => {
    // Arrange
    const resolveAuthSession = vi.fn(async () => ({}))
    const { server, values } = await createServer({ resolveAuthSession })
    values.delete('hub-auth-session')

    // Act
    const response = await server.inject({
      url: '/cattle',
      auth: {
        strategy: HUB_AUTH_STRATEGY,
        credentials: { user: { sub: 'user-1' }, refused: true }
      }
    })

    // Assert
    expect(response.statusCode).toBe(302)
    expect(response.headers.location).toBe('/auth/not-authorised')
    expect(resolveAuthSession).not.toHaveBeenCalled()
  })

  test('does not call resolveAuthSession for a session that is not refused', async () => {
    // Arrange
    const resolveAuthSession = vi.fn(async () => ({}))
    const { server, values } = await createServer({ resolveAuthSession })
    values.set('hub-auth-session', { sub: 'user-1' })

    // Act
    const response = await server.inject({ url: '/cattle' })

    // Assert
    expect(response.statusCode).toBe(200)
    expect(resolveAuthSession).not.toHaveBeenCalled()
  })

  test('POST /signout still signs a refused session out', async () => {
    // Arrange
    const resolveAuthSession = vi.fn(async () => ({ denied: true }))
    const { server, values } = await createServer({ resolveAuthSession })

    // Act
    const response = await server.inject({
      method: 'POST',
      url: '/signout',
      payload: { _csrf: 'csrf-token' }
    })

    // Assert
    expect(response.statusCode).toBe(302)
    expect(response.headers.location).toBe('https://identity.example/logout')
    expect(values.get('hub-auth-session')).toBeUndefined()
    expect(resolveAuthSession).not.toHaveBeenCalled()
  })
})
