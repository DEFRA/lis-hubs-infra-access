// The infra-core request-context key the signed-in user's hub JWT is kept
// under, once the spoke has verified it or the hub session has authenticated
// the request. The infra-core submission client reads the same key.
export const USER_TOKEN = 'user_token'
