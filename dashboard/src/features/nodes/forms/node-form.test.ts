import { describe, expect, it } from 'bun:test'
import { inferNodeVerification, nodeFormDefaultValues, nodeFormSchema, nodeVerificationPayload, previewConnection } from './node-form'

const pin = 'ab'.repeat(32)

describe('node TLS verification', () => {
  it('infers fingerprint before PEM and defaults to system trust', () => {
    expect(inferNodeVerification({})).toBe('trusted')
    expect(inferNodeVerification({ server_ca: 'pem' })).toBe('pem')
    expect(inferNodeVerification({ server_ca: 'pem', certificate_sha256: pin })).toBe('fingerprint')
    expect(inferNodeVerification({ certificate_sha256: pin })).toBe('fingerprint')
  })

  it('clears both saved verification fields when selecting trusted certificates', () => {
    expect(nodeVerificationPayload({ verification: 'trusted', server_ca: 'old pem', certificate_sha256: pin })).toEqual({ server_ca: '', certificate_sha256: null })
  })

  it('normalizes pins and clears inactive PEM on save', () => {
    expect(nodeVerificationPayload({ verification: 'fingerprint', server_ca: 'old pem', certificate_sha256: Array(32).fill('AB').join(':') })).toEqual({ server_ca: '', certificate_sha256: pin })
    expect(nodeVerificationPayload({ verification: 'pem', server_ca: ' pem ', certificate_sha256: pin })).toEqual({ server_ca: 'pem', certificate_sha256: null })
  })

  it('requires verification input only for the selected policy', () => {
    const values = { ...nodeFormDefaultValues, name: 'node', address: 'node.example.com', api_key: 'key', core_config_id: 1 }
    expect(nodeFormSchema.safeParse(values).success).toBe(true)
    expect(nodeFormSchema.safeParse({ ...values, verification: 'pem' }).success).toBe(false)
    expect(nodeFormSchema.safeParse({ ...values, verification: 'fingerprint', certificate_sha256: 'bad' }).success).toBe(false)
    expect(nodeFormSchema.safeParse({ ...values, verification: 'fingerprint', certificate_sha256: pin }).success).toBe(true)
    expect(nodeFormSchema.safeParse({ ...values, verification: 'pem', server_ca: 'pem' }).success).toBe(true)
  })
})

describe('node connection string preview', () => {
  it('shows the endpoint and fingerprint, never the API key', async () => {
    // the connection strings published with PasarGuard's own tests for this format
    type Fixture = [address: string, protocol: string, maintenance: number, value: string]
    const { default: fixtures } = await import('../../../../../tests/node-connections.json')
    for (const [address, protocol, maintenance, value] of fixtures as Fixture[]) {
      expect(previewConnection(value)).toEqual({
        address,
        protocol: protocol as 'grpc' | 'rest',
        port: 62050,
        maintenance,
        fingerprint: '101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f',
      })
    }
  })

  it('returns undefined for anything that is not a connection string', () => {
    for (const bad of ['', 'not a string', 'pasarguard://bad', 'pasarguard://' + 'A'.repeat(100), 'http://203.0.113.10:62050']) {
      expect(previewConnection(bad)).toBeUndefined()
    }
  })
})
