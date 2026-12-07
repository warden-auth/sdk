export interface Subscription {
  name: string
  level: number
  /** Unix seconds */
  expiry: number
  /** Seconds remaining */
  timeleft: number
}

export interface User {
  username: string
  ip: string | null
  hwid: string | null
  /** Unix seconds */
  createdate: number
  /** Unix seconds */
  lastlogin: number | null
  subscriptions: Subscription[]
}

export interface AppInfo {
  numUsers?: number
  numOnlineUsers?: number
  numKeys?: number
  version?: string
}

export interface ChatMessage {
  author: string
  message: string
  timestamp: number
}

export interface WardenOptions {
  appId: string
  publicKey: string
  version?: string
  apiUrl?: string
  timeoutMs?: number
}

export declare class WardenError extends Error {
  response: Record<string, unknown>
  constructor(message: string, response?: Record<string, unknown>)
}

export declare class Warden {
  constructor(options: WardenOptions)
  readonly appId: string
  readonly version: string
  readonly apiUrl: string
  /** Extra HTTP headers sent with every request. */
  headers: Record<string, string>
  sessionId: string | null
  user: User | null
  appInfo: AppInfo
  /** Hashed machine id. Resolved during init(); may be set before init(). */
  hwid: string | null

  init(hash?: string): Promise<Record<string, unknown>>
  login(username: string, password: string): Promise<User>
  register(username: string, password: string, key: string, email?: string): Promise<User>
  license(key: string): Promise<User>
  upgrade(username: string, key: string): Promise<void>
  check(): Promise<boolean>
  checkBlacklist(): Promise<boolean>
  var(name: string): Promise<string>
  getVar(name: string): Promise<string>
  setVar(name: string, value: string): Promise<void>
  file(fileId: string): Promise<Uint8Array>
  /** A file's details without downloading it. release and notes come from the dashboard's releases. */
  fileInfo(fileId: string): Promise<{ name: string; size: number; sha256: string; version: string; release: string | null; notes: string | null }>
  webhook(webId: string, params?: string, body?: string, contentType?: string): Promise<string>
  log(message: string): Promise<void>
  /** Report tampering your program detected. Follow `action`: "continue", "refuse" (stop, show `message`) or "banned". */
  tamper(kind: "debugger" | "tool" | "hook" | "modified", detail?: string): Promise<{ action: "continue" | "refuse" | "banned"; message: string }>
  ban(reason?: string): Promise<void>
  fetchOnline(): Promise<string[]>
  fetchStats(): Promise<AppInfo>
  chatGet(channel: string): Promise<ChatMessage[]>
  chatSend(channel: string, message: string): Promise<void>
  logout(): Promise<void>
}

export declare function getHwid(): Promise<string>
export declare function _ed25519VerifyFallback(publicKey: Uint8Array, signature: Uint8Array, message: Uint8Array): Promise<boolean>

export default Warden
