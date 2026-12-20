import { defineLocaleKeySuite } from '@/features/core-editor/kit/locale-key-scan.test-support'

// The OpenVPN entry of the users menu: one item, "Copy OpenVPN link".
defineLocaleKeySuite('OpenVPN download', /^usersTable\.(copyOpenVpnLink|openVpnLinkCopied)/, [
  'usersTable.copyOpenVpnLink',
  'usersTable.openVpnLinkCopied',
])
