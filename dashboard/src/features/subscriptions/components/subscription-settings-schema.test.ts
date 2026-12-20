import { describe, expect, it } from 'bun:test'

import { defaultSubscriptionRules, subscriptionSchema } from './subscription-settings-schema'

// The panel matches these patterns with Python's re, which takes a case-insensitive flag inline, (?i).
// JavaScript takes it as a flag, so the helper moves it: the patterns themselves are the panel's.
const toJsPattern = (pattern: string) => {
  const inline = /^\(\?i\)/
  return inline.test(pattern) ? { source: pattern.replace(inline, ''), flags: 'i' } : { source: pattern, flags: '' }
}
const matchDefaultRule = (userAgent: string) => {
  const rule = defaultSubscriptionRules.find(({ pattern }) => {
    const { source, flags } = toJsPattern(pattern)
    return new RegExp(source, flags).test(userAgent)
  })
  return rule?.target
}

describe('the rules form accepts the OpenVPN rule', () => {
  it('takes openvpn as a rule target, so the settings page can be saved with the rule in it', () => {
    const rule = subscriptionSchema.shape.rules.element.parse({ pattern: '(?i)openvpn', target: 'openvpn' })
    expect(rule.target).toBe('openvpn')
    // A rule the panel refuses (the target is not a format) must not reach the API through the form.
    expect(subscriptionSchema.shape.rules.element.safeParse({ pattern: 'x', target: 'no-such-format' }).success).toBe(false)
  })

  it('round-trips the manual OpenVPN switch like the other formats', () => {
    expect(subscriptionSchema.shape.manual_sub_request.parse({ openvpn: false })?.openvpn).toBe(false)
    expect(subscriptionSchema.shape.manual_sub_request.parse({ openvpn: true })?.openvpn).toBe(true)
  })
})

describe('default subscription rules', () => {
  it('start with the OpenVPN rule, before any rule that could shadow it', () => {
    expect(defaultSubscriptionRules[0]?.target).toBe('openvpn')
    expect(matchDefaultRule('OpenVPN Connect/3.10 (Android)')).toBe('openvpn')
    expect(matchDefaultRule('OpenVPN/3.10')).toBe('openvpn')
    // And it shadows nothing: the clients below are matched by their own rule as before.
    expect(matchDefaultRule('v2rayN/7.15')).toBe('links')
    expect(matchDefaultRule('Streisand/1.0')).toBe('xray')
    expect(matchDefaultRule('unknown-client/1.0')).toBe('links_base64')
  })

  it('uses the first matching rule for built-in clients', () => {
    expect(matchDefaultRule('v2rayN/7.15')).toBe('links')
    expect(matchDefaultRule('v2rayNG/1.10')).toBe('links')
    expect(matchDefaultRule('Happ/2.0')).toBe('xray')
    expect(matchDefaultRule('Streisand/1.0')).toBe('xray')
    expect(matchDefaultRule('ktor-client/2.3')).toBe('xray')
  })

  it('keeps other clients on the catch-all and has no InHive rule', () => {
    expect(matchDefaultRule('InHive/1.0')).toBe('links_base64')
    expect(matchDefaultRule('unknown-client/1.0')).toBe('links_base64')
    expect(defaultSubscriptionRules.some(rule => /inhive/i.test(rule.pattern))).toBe(false)
  })
})
