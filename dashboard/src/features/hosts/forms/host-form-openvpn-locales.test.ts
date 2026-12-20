import { defineLocaleKeySuite } from '@/features/core-editor/kit/locale-key-scan.test-support'

defineLocaleKeySuite('OpenVPN host', /^hostsDialog\.openvpn\./, [
  'hostsDialog.openvpn.hint',
  'hostsDialog.openvpn.endpoints.title',
  'hostsDialog.openvpn.endpoints.hint',
  'hostsDialog.openvpn.endpoints.list',
  'hostsDialog.openvpn.endpoints.address',
  'hostsDialog.openvpn.endpoints.protocol',
  'hostsDialog.openvpn.endpoints.remove',
  'hostsDialog.openvpn.endpoints.add',
  'hostsDialog.openvpn.endpoints.cap',
])
