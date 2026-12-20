import { defineLocaleKeySuite } from '@/features/core-editor/kit/locale-key-scan.test-support'

defineLocaleKeySuite('OpenVPN host', /^hostsDialog\.openvpn\./, [
  'hostsDialog.openvpn.hint',
  'hostsDialog.openvpn.overrides.title',
  'hostsDialog.openvpn.overrides.hint',
  'hostsDialog.openvpn.overrides.protocol',
  'hostsDialog.openvpn.overrides.protocolInbound',
  'hostsDialog.openvpn.overrides.tunMtu',
  'hostsDialog.openvpn.overrides.mssfix',
  'hostsDialog.openvpn.overrides.renegSec',
  'hostsDialog.openvpn.overrides.connectRetry',
  'hostsDialog.openvpn.overrides.connectTimeout',
  'hostsDialog.openvpn.overrides.pingRestart',
  'hostsDialog.openvpn.overrides.remoteRandom',
  'hostsDialog.openvpn.overrides.float',
  'hostsDialog.openvpn.overrides.persistTun',
  'hostsDialog.openvpn.overrides.persistKey',
  'hostsDialog.openvpn.overrides.routeNopull',
])
