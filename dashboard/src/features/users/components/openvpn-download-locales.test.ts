import { defineLocaleKeySuite } from '@/features/core-editor/kit/locale-key-scan.test-support'

// The OpenVPN and Telegram entries of the users menu: named by protocol alone, like every other entry.
// OpenVPN's copied link and Telegram's "no proxy" notice are the two strings they carry.
defineLocaleKeySuite('OpenVPN and Telegram copy', /^usersTable\.(openVpnLinkCopied|noTelegramProxy)/, [
  'usersTable.openVpnLinkCopied',
  'usersTable.noTelegramProxy',
])
