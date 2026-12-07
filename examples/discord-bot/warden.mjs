// Tiny client for Warden's Seller API. Runs on your server only: the seller key can create and
// delete keys, so it must never ship in client software.
export class WardenSellerApi {
  constructor({ siteUrl, sellerKey }) {
    if (!siteUrl || !sellerKey) throw new Error("Set WARDEN_URL and WARDEN_SELLER_KEY in .env")
    this.url = `${siteUrl.replace(/\/+$/, "")}/api/seller`
    this.sellerKey = sellerKey
  }

  /** Calls one Seller API action. Resolves with the response, or throws with the server's message. */
  async call(type, params = {}) {
    const body = { type }
    for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null) body[k] = String(v)
    let res
    try {
      res = await fetch(this.url, {
        method: "POST",
        headers: { authorization: `Bearer ${this.sellerKey}`, "content-type": "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(15_000),
      })
    } catch (e) {
      throw new Error(`Could not reach Warden: ${e?.message ?? e}`)
    }
    const data = await res.json().catch(() => ({}))
    if (!data.success) throw new Error(data.message ?? `Warden returned HTTP ${res.status}`)
    return data
  }
}
