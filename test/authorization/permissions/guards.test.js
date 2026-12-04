import { afterEach, expect, test, vi } from 'vitest'

import {
  demandPermission,
  refusePermission
} from '../../../src/authorization/permissions/guards.js'

const { logger } = vi.hoisted(() => ({ logger: { warn: vi.fn() } }))

vi.mock('@defra/lis-hubs-infra-core', () => ({ logger }))

afterEach(() => {
  vi.clearAllMocks()
})

function createToolkit() {
  return {
    continue: Symbol('continue')
  }
}

test('permission demand rejects missing permission configuration', () => {
  // Arrange
  // Act
  let noOptionsError
  try {
    demandPermission()
  } catch (e) {
    noOptionsError = e
  }
  let emptyPermissionError
  try {
    demandPermission({ permission: '' })
  } catch (e) {
    emptyPermissionError = e
  }
  let invalidPermissionError
  try {
    demandPermission({ permission: 123 })
  } catch (e) {
    invalidPermissionError = e
  }

  // Assert
  expect(noOptionsError).toBeInstanceOf(Error)
  expect(noOptionsError?.message).toMatch(/requires a permission/)
  expect(emptyPermissionError).toBeInstanceOf(Error)
  expect(emptyPermissionError?.message).toMatch(/requires a permission/)
  expect(invalidPermissionError).toBeInstanceOf(Error)
  expect(invalidPermissionError?.message).toMatch(/requires a permission/)
})

test('permission demand denies a user without the required permission', () => {
  // Arrange
  const h = createToolkit()
  const request = {
    auth: {
      credentials: {
        user: {
          statements: [{ role: 'lis-role-reader', cphs: '*', permissions: [] }]
        }
      }
    },
    params: { cph: '10/081/1234' }
  }
  const demand = demandPermission({
    permission: 'lis-perm-cattle-write',
    getCph: ({ params }) => params.cph
  })

  // Act
  const result = demand(request, h)

  // Assert
  expect(result.isBoom).toBe(true)
  expect(result.output.statusCode).toBe(403)
})

test('permission demand denies a user with the permission granted for another CPH', () => {
  // Arrange
  const h = createToolkit()
  const request = {
    auth: {
      credentials: {
        user: {
          statements: [
            {
              role: 'lis-role-cattle-read',
              cphs: ['10/081/1234'],
              permissions: ['lis-perm-cattle-read']
            }
          ]
        }
      }
    },
    params: { cph: '10/081/9999' }
  }
  const demand = demandPermission({
    permission: 'lis-perm-cattle-read',
    getCph: ({ params }) => params.cph
  })

  // Act
  const result = demand(request, h)

  // Assert
  expect(result.isBoom).toBe(true)
  expect(result.output.statusCode).toBe(403)
})

test('permission demand denies an unauthenticated request', () => {
  // Arrange
  const h = createToolkit()
  const request = { auth: { credentials: null } }
  const demand = demandPermission({ permission: 'lis-perm-cattle-read' })

  // Act
  const result = demand(request, h)

  // Assert
  expect(result.isBoom).toBe(true)
  expect(result.output.statusCode).toBe(403)
})

test('permission demand continues when the requirement is met', () => {
  // Arrange
  const h = createToolkit()
  const request = {
    auth: {
      credentials: {
        user: {
          statements: [
            {
              role: 'lis-role-caseworker',
              cphs: '*',
              permissions: ['lis-perm-cattle-read']
            }
          ]
        }
      }
    }
  }

  // Act
  const permissionResult = demandPermission({
    permission: 'lis-perm-cattle-read'
  })(request, h)

  // Assert
  expect(permissionResult).toBe(h.continue)
})

test('permission demand ignores the legacy request.app.hubAuth', () => {
  // Arrange
  const h = createToolkit()
  const request = {
    app: {
      hubAuth: {
        statements: [
          {
            role: 'lis-role-caseworker',
            cphs: '*',
            permissions: ['lis-perm-cattle-read']
          }
        ]
      }
    }
  }

  // Act
  const result = demandPermission({ permission: 'lis-perm-cattle-read' })(
    request,
    h
  )

  // Assert
  expect(result.isBoom).toBe(true)
  expect(result.output.statusCode).toBe(403)
})

test('refusePermission() returns a 403 Boom', () => {
  // Arrange
  const request = { method: 'get', path: '/cattle/10-081-1234' }

  // Act
  const result = refusePermission(request)

  // Assert
  expect(result.isBoom).toBe(true)
  expect(result.output.statusCode).toBe(403)
})

test('refusePermission() logs a warning with the method, path and 403 status, and no query string', () => {
  // Arrange
  const request = {
    method: 'get',
    path: '/cattle/10-081-1234',
    url: new URL('http://localhost/cattle/10-081-1234?email=a@b.com'),
    query: { email: 'a@b.com' }
  }

  // Act
  refusePermission(request)

  // Assert
  expect(logger.warn).toHaveBeenCalledTimes(1)
  expect(logger.warn).toHaveBeenCalledWith(
    {
      http: {
        request: { method: 'get' },
        response: { status_code: 403 }
      },
      url: { path: '/cattle/10-081-1234' }
    },
    'Permission refused'
  )
  expect(JSON.stringify(logger.warn.mock.calls[0])).not.toContain('email')
})

test('demandPermission() logs a warning when it refuses', () => {
  // Arrange
  const h = createToolkit()
  const request = {
    method: 'post',
    path: '/register',
    auth: { credentials: { user: { statements: [] } } }
  }

  // Act
  demandPermission({ permission: 'lis-perm-cattle-write' })(request, h)

  // Assert
  expect(logger.warn).toHaveBeenCalledTimes(1)
  expect(logger.warn).toHaveBeenCalledWith(
    expect.objectContaining({
      http: expect.objectContaining({ response: { status_code: 403 } }),
      url: { path: '/register' }
    }),
    'Permission refused'
  )
})

test('demandPermission() logs nothing when it grants', () => {
  // Arrange
  const h = createToolkit()
  const request = {
    method: 'get',
    path: '/register',
    auth: {
      credentials: {
        user: {
          statements: [
            {
              role: 'lis-role-caseworker',
              cphs: '*',
              permissions: ['lis-perm-cattle-read']
            }
          ]
        }
      }
    }
  }

  // Act
  demandPermission({ permission: 'lis-perm-cattle-read' })(request, h)

  // Assert
  expect(logger.warn).not.toHaveBeenCalled()
})
