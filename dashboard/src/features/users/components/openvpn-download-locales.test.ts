import { defineLocaleKeySuite } from '@/features/core-editor/kit/locale-key-scan.test-support'

defineLocaleKeySuite('OpenVPN download', /^usersTable\.(downloadOpenVpn|copyOpenVpnLink|openVpnLinkCopied)/, [
  'usersTable.downloadOpenVpn',
  'usersTable.copyOpenVpnLink',
  'usersTable.openVpnLinkCopied',
])
