import { defineLocaleKeySuite } from '@/features/core-editor/kit/locale-key-scan.test-support'

// The OpenVPN menu: the bare link, then each core's file (download, copy link, QR), then the zip of every core.
defineLocaleKeySuite(
  'OpenVPN download',
  /^usersTable\.(copyOpenVpnLink|openVpnLinkCopied|openVpnDownloadCore|openVpnCopyCore|openVpnQrCore|openVpnDownloadAll|openVpnCopyAll|openVpnQrAll)/,
  [
    'usersTable.copyOpenVpnLink',
    'usersTable.openVpnLinkCopied',
    'usersTable.openVpnDownloadCore',
    'usersTable.openVpnCopyCore',
    'usersTable.openVpnQrCore',
    'usersTable.openVpnDownloadAll',
    'usersTable.openVpnCopyAll',
    'usersTable.openVpnQrAll',
  ],
)
