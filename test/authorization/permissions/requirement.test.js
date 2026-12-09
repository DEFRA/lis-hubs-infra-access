import { describe, expect, test } from 'vitest'

import {
  meetsPermissionRequirement,
  parsePermissionRequirement
} from '../../../src/authorization/permissions/requirement.js'

const INVALID_MESSAGE =
  'Invalid spoke permission: give a permission string, { any: [...] } or { all: [...] } with at least one permission string'

function userWith(...permissionLists) {
  return {
    statements: permissionLists.map((permissions, index) => ({
      role: `role-${index}`,
      cphs: [`10/081/000${index}`],
      permissions
    }))
  }
}

describe('parsePermissionRequirement()', () => {
  test('takes a permission string', () => {
    // Act
    const requirement = parsePermissionRequirement('lis-perm-cattle-home-read')

    // Assert
    expect(requirement).toEqual({
      match: 'all',
      permissions: ['lis-perm-cattle-home-read']
    })
  })

  test('takes { any }', () => {
    // Act
    const requirement = parsePermissionRequirement({
      any: ['lis-perm-cattle-read', 'lis-perm-sheep-read']
    })

    // Assert
    expect(requirement).toEqual({
      match: 'any',
      permissions: ['lis-perm-cattle-read', 'lis-perm-sheep-read']
    })
  })

  test('takes { all }', () => {
    // Act
    const requirement = parsePermissionRequirement({
      all: ['lis-perm-cattle-read', 'lis-perm-cattle-home-read']
    })

    // Assert
    expect(requirement).toEqual({
      match: 'all',
      permissions: ['lis-perm-cattle-read', 'lis-perm-cattle-home-read']
    })
  })

  test.each([
    ['undefined', undefined],
    ['null', null],
    ['an empty string', ''],
    ['an empty object', {}],
    ['an empty any list', { any: [] }],
    ['an empty permission string', { all: [''] }],
    ['a non-string permission', { any: [1] }],
    ['both any and all', { any: ['a'], all: ['b'] }],
    ['an unknown key', { some: ['a'] }],
    ['a nested requirement', { any: [{ any: ['a'] }] }],
    ['an array', ['a']]
  ])('rejects %s', (_name, permission) => {
    expect(() => parsePermissionRequirement(permission)).toThrow(
      new Error(INVALID_MESSAGE)
    )
  })
})

describe('meetsPermissionRequirement()', () => {
  test('allows a permission held on any holding', () => {
    // Arrange
    const user = userWith(
      ['lis-perm-cattle-read'],
      ['lis-perm-cattle-home-read']
    )

    // Act
    const result = meetsPermissionRequirement(
      user,
      parsePermissionRequirement('lis-perm-cattle-home-read')
    )

    // Assert
    expect(result).toBe(true)
  })

  test('refuses a permission not held', () => {
    // Arrange
    const user = userWith(['lis-perm-cattle-read'])

    // Act
    const result = meetsPermissionRequirement(
      user,
      parsePermissionRequirement('lis-perm-cattle-home-read')
    )

    // Assert
    expect(result).toBe(false)
  })

  test('any needs one of the list', () => {
    // Arrange
    const requirement = parsePermissionRequirement({
      any: ['lis-perm-cattle-read', 'lis-perm-sheep-read']
    })

    // Act
    const withOne = meetsPermissionRequirement(
      userWith(['lis-perm-sheep-read']),
      requirement
    )
    const withNone = meetsPermissionRequirement(
      userWith(['lis-perm-pigs-read']),
      requirement
    )

    // Assert
    expect(withOne).toBe(true)
    expect(withNone).toBe(false)
  })

  test('all needs every one, across statements', () => {
    // Arrange
    const requirement = parsePermissionRequirement({
      all: ['lis-perm-cattle-read', 'lis-perm-cattle-home-read']
    })

    // Act
    const acrossStatements = meetsPermissionRequirement(
      userWith(['lis-perm-cattle-read'], ['lis-perm-cattle-home-read']),
      requirement
    )
    const withOne = meetsPermissionRequirement(
      userWith(['lis-perm-cattle-read']),
      requirement
    )

    // Assert
    expect(acrossStatements).toBe(true)
    expect(withOne).toBe(false)
  })

  test('does not rank levels', () => {
    // Arrange
    const user = userWith(['lis-perm-cattle-home-write'])

    // Act
    const result = meetsPermissionRequirement(
      user,
      parsePermissionRequirement('lis-perm-cattle-home-read')
    )

    // Assert
    expect(result).toBe(false)
  })

  test('matches exactly', () => {
    // Arrange
    const user = userWith([' LIS-PERM-CATTLE-HOME-READ '])

    // Act
    const result = meetsPermissionRequirement(
      user,
      parsePermissionRequirement('lis-perm-cattle-home-read')
    )

    // Assert
    expect(result).toBe(false)
  })

  test('refuses a user with no statements', () => {
    // Act
    const result = meetsPermissionRequirement(
      { statements: [] },
      parsePermissionRequirement({ any: ['lis-perm-cattle-home-read'] })
    )

    // Assert
    expect(result).toBe(false)
  })

  test('refuses a null user', () => {
    // Act
    const result = meetsPermissionRequirement(
      null,
      parsePermissionRequirement({ all: ['lis-perm-cattle-home-read'] })
    )

    // Assert
    expect(result).toBe(false)
  })
})
