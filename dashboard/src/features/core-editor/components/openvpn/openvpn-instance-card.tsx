import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { OPENVPN_ALLOWED_TLS_VERSIONS_MIN, OPENVPN_AUTHS, OPENVPN_CIPHERS, OPENVPN_MAX_CLIENTS, OPENVPN_MAX_RENEG_SEC, OPENVPN_MAX_SOCKET_BUFFER, OPENVPN_MAX_TUN_MTU, OPENVPN_MAX_VERB, OPENVPN_PROTOCOLS, type OpenVpnInstanceDraft, type OpenVpnInstanceField } from '@/features/core-editor/kit/openvpn-config'
import { cn } from '@/lib/utils'
import { Trash2 } from 'lucide-react'
import { useTranslation } from 'react-i18next'

type OpenVpnInstanceCardProps = {
  index: number
  instance: OpenVpnInstanceDraft
  invalidFields: ReadonlySet<OpenVpnInstanceField>
  canRemove: boolean
  disabled: boolean
  onChange: (patch: Partial<OpenVpnInstanceDraft>) => void
  onRemove: () => void
}

/** A whole number from a number input; text that is not one keeps the field's previous value. */
function parseWholeNumber(raw: string): number | null {
  if (!/^-?\d+$/.test(raw.trim())) return null
  const value = Number(raw.trim())
  return Number.isSafeInteger(value) ? value : null
}

export function OpenVpnInstanceCard({ index, instance, invalidFields, canRemove, disabled, onChange, onRemove }: OpenVpnInstanceCardProps) {
  const { t } = useTranslation()
  const id = (field: OpenVpnInstanceField) => `openvpn-instance-${index}-${field}`
  const invalid = (field: OpenVpnInstanceField) => invalidFields.has(field)

  const numberField = (field: 'port' | 'maxClients' | 'tunMtu' | 'renegSec' | 'sndbuf' | 'rcvbuf' | 'verb', raw: string) => {
    const value = parseWholeNumber(raw)
    if (value !== null) onChange({ [field]: value } as Partial<OpenVpnInstanceDraft>)
  }

  return (
    <div className="space-y-4 rounded-md border p-4">
      <div className="flex items-center justify-between gap-3">
        <h3 className="text-sm font-medium">{t('coreEditor.openvpn.instance.title', { defaultValue: 'Server {{number}}', number: index + 1 })}</h3>
        <Button type="button" variant="ghost" size="icon" className="shrink-0" disabled={disabled || !canRemove} onClick={onRemove} aria-label={t('coreEditor.openvpn.instance.remove', { defaultValue: 'Remove server' })}>
          <Trash2 className="h-4 w-4" />
        </Button>
      </div>

      <div className="grid grid-cols-1 gap-x-4 gap-y-4 sm:grid-cols-2">
        <div className="grid min-w-0 content-start gap-1.5">
          <Label htmlFor={id('tag')}>{t('coreEditor.openvpn.field.tag', { defaultValue: 'Name (tag)' })}</Label>
          <Input id={id('tag')} className="h-10" dir="ltr" disabled={disabled} value={instance.tag} isError={invalid('tag')} onChange={e => onChange({ tag: e.target.value })} />
          <p className={cn('text-xs', invalid('tag') ? 'text-destructive' : 'text-muted-foreground')}>
            {invalid('tag') ? t('coreEditor.openvpn.issue.tag', { defaultValue: '1 to 64 letters, digits, dot, underscore or dash; unique in this core.' }) : t('coreEditor.openvpn.field.tagHint', { defaultValue: 'Hosts and groups refer to it.' })}
          </p>
        </div>
        <div className="grid min-w-0 content-start gap-1.5">
          <Label htmlFor={id('protocol')}>{t('coreEditor.openvpn.field.protocol', { defaultValue: 'Protocol' })}</Label>
          <Select value={instance.protocol} disabled={disabled} onValueChange={value => onChange({ protocol: value as OpenVpnInstanceDraft['protocol'] })}>
            <SelectTrigger id={id('protocol')} className="h-10 w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {OPENVPN_PROTOCOLS.map(protocol => (
                <SelectItem key={protocol} value={protocol}>
                  {protocol === 'udp' ? t('coreEditor.openvpn.protocol.udp', { defaultValue: 'UDP (recommended)' }) : t('coreEditor.openvpn.protocol.tcp', { defaultValue: 'TCP' })}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="grid min-w-0 content-start gap-1.5">
          <Label htmlFor={id('port')}>{t('coreEditor.openvpn.field.port', { defaultValue: 'Port' })}</Label>
          <Input id={id('port')} className="h-10" dir="ltr" type="number" inputMode="numeric" min={1} max={65535} disabled={disabled} value={instance.port} isError={invalid('port')} onChange={e => numberField('port', e.target.value)} />
          {invalid('port') && <p className="text-destructive text-xs">{t('coreEditor.openvpn.issue.port', { defaultValue: 'A whole number from 1 to 65535.' })}</p>}
        </div>
        <div className="grid min-w-0 content-start gap-1.5">
          <Label htmlFor={id('network')}>{t('coreEditor.openvpn.field.network', { defaultValue: 'Client network' })}</Label>
          <Input id={id('network')} className="h-10" dir="ltr" placeholder="10.8.0.0/24" disabled={disabled} value={instance.network} isError={invalid('network')} onChange={e => onChange({ network: e.target.value })} />
          <p className={cn('text-xs', invalid('network') ? 'text-destructive' : 'text-muted-foreground')}>
            {invalid('network')
              ? t('coreEditor.openvpn.issue.network', { defaultValue: 'An IPv4 network such as 10.8.0.0/24, with a prefix from /24 to /30, that does not overlap another server.' })
              : t('coreEditor.openvpn.field.networkHint', { defaultValue: 'Where clients get their addresses. It must not overlap another server.' })}
          </p>
        </div>
        <div className="grid min-w-0 content-start gap-1.5">
          <Label htmlFor={id('cipher')}>{t('coreEditor.openvpn.field.cipher', { defaultValue: 'Cipher' })}</Label>
          <Select value={instance.cipher} disabled={disabled} onValueChange={value => onChange({ cipher: value as OpenVpnInstanceDraft['cipher'] })}>
            <SelectTrigger id={id('cipher')} className="h-10 w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {OPENVPN_CIPHERS.map(cipher => (
                <SelectItem key={cipher} value={cipher}>
                  {cipher}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="grid min-w-0 content-start gap-1.5">
          <Label htmlFor={id('auth')}>{t('coreEditor.openvpn.field.auth', { defaultValue: 'Digest' })}</Label>
          <Select value={instance.auth} disabled={disabled} onValueChange={value => onChange({ auth: value as OpenVpnInstanceDraft['auth'] })}>
            <SelectTrigger id={id('auth')} className="h-10 w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {OPENVPN_AUTHS.map(auth => (
                <SelectItem key={auth} value={auth}>
                  {auth}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="grid min-w-0 content-start gap-1.5">
          <Label htmlFor={id('keepalive')}>{t('coreEditor.openvpn.field.keepalive', { defaultValue: 'Keepalive' })}</Label>
          <Input id={id('keepalive')} className="h-10" dir="ltr" placeholder="10 60" disabled={disabled} value={instance.keepalive} isError={invalid('keepalive')} onChange={e => onChange({ keepalive: e.target.value })} />
          <p className={cn('text-xs', invalid('keepalive') ? 'text-destructive' : 'text-muted-foreground')}>
            {invalid('keepalive')
              ? t('coreEditor.openvpn.issue.keepalive', { defaultValue: 'Two whole numbers in seconds, the second at least the first.' })
              : t('coreEditor.openvpn.field.keepaliveHint', { defaultValue: 'Ping every N seconds, reconnect after M.' })}
          </p>
        </div>
        <div className="grid min-w-0 content-start gap-1.5">
          <Label htmlFor={id('tunMtu')}>{t('coreEditor.openvpn.field.tunMtu', { defaultValue: 'TUN MTU' })}</Label>
          <Input id={id('tunMtu')} className="h-10" dir="ltr" type="number" inputMode="numeric" min={0} max={OPENVPN_MAX_TUN_MTU} disabled={disabled} value={instance.tunMtu} isError={invalid('tunMtu')} onChange={e => numberField('tunMtu', e.target.value)} />
          <p className={cn('text-xs', invalid('tunMtu') ? 'text-destructive' : 'text-muted-foreground')}>
            {invalid('tunMtu')
              ? t('coreEditor.openvpn.issue.tunMtu', { defaultValue: '0 for the default, or a whole number from 576 to 9000.' })
              : t('coreEditor.openvpn.field.tunMtuHint', { defaultValue: '0 uses the OpenVPN default.' })}
          </p>
        </div>
        <div className="grid min-w-0 content-start gap-1.5">
          <Label htmlFor={id('maxClients')}>{t('coreEditor.openvpn.field.maxClients', { defaultValue: 'Connection limit default' })}</Label>
          <Input id={id('maxClients')} className="h-10" dir="ltr" type="number" inputMode="numeric" min={0} max={OPENVPN_MAX_CLIENTS} disabled={disabled} value={instance.maxClients} isError={invalid('maxClients')} onChange={e => numberField('maxClients', e.target.value)} />
          <p className={cn('text-xs', invalid('maxClients') ? 'text-destructive' : 'text-muted-foreground')}>
            {invalid('maxClients')
              ? t('coreEditor.openvpn.issue.maxClients', { defaultValue: 'A whole number from 0 to 4294967295.' })
              : t('coreEditor.openvpn.field.maxClientsHint', { defaultValue: 'Concurrent sessions per user on this server. 0 is unlimited; a per-user limit overrides it.' })}
          </p>
        </div>
        <div className="grid min-w-0 content-start gap-1.5 sm:col-span-2">
          <Label htmlFor={id('dnsServers')}>{t('coreEditor.openvpn.field.dnsServers', { defaultValue: 'DNS servers' })}</Label>
          <Input id={id('dnsServers')} className="h-10" dir="ltr" placeholder="1.1.1.1, 8.8.8.8" disabled={disabled} value={instance.dnsServers.join(', ')} isError={invalid('dnsServers')} onChange={e => onChange({ dnsServers: e.target.value.split(',') })} />
          <p className={cn('text-xs', invalid('dnsServers') ? 'text-destructive' : 'text-muted-foreground')}>
            {invalid('dnsServers')
              ? t('coreEditor.openvpn.issue.dnsServers', { defaultValue: 'Comma-separated IP addresses, or leave empty.' })
              : t('coreEditor.openvpn.field.dnsServersHint', { defaultValue: 'Pushed to clients. Comma-separated; empty uses the client\'s own.' })}
          </p>
        </div>
        <div className="flex items-center justify-between gap-3 rounded-md border p-3 sm:col-span-2">
          <Label htmlFor={id('redirectGateway')} className="font-normal">
            {t('coreEditor.openvpn.field.redirectGateway', { defaultValue: 'Route all traffic through the VPN' })}
            <span className="text-muted-foreground block text-xs font-normal">{t('coreEditor.openvpn.field.redirectGatewayHint', { defaultValue: 'Clients send all their traffic through this server. Off lets them reach only the VPN network.' })}</span>
          </Label>
          <Checkbox id={id('redirectGateway')} checked={instance.redirectGateway} disabled={disabled} onCheckedChange={checked => onChange({ redirectGateway: checked === true })} />
        </div>

        <h4 className="text-muted-foreground pt-2 text-xs font-medium tracking-wide uppercase sm:col-span-2">
          {t('coreEditor.openvpn.serverSettings.title', { defaultValue: 'Server settings' })}
        </h4>
        <p className="text-muted-foreground text-xs sm:col-span-2">
          {t('coreEditor.openvpn.serverSettings.hint', { defaultValue: 'Written into the server configuration. Leave a field at 0 or empty to keep the OpenVPN default.' })}
        </p>
        <div className="flex items-center justify-between gap-3 rounded-md border p-3">
          <Label htmlFor={id('clientToClient')} className="font-normal">
            {t('coreEditor.openvpn.field.clientToClient', { defaultValue: 'Let clients reach each other' })}
            <span className="text-muted-foreground block text-xs font-normal">{t('coreEditor.openvpn.field.clientToClientHint', { defaultValue: 'Off for most users: they only need the route out through the server.' })}</span>
          </Label>
          <Switch id={id('clientToClient')} checked={instance.clientToClient} disabled={disabled} onCheckedChange={checked => onChange({ clientToClient: checked })} />
        </div>
        <div className="flex items-center justify-between gap-3 rounded-md border p-3">
          <Label htmlFor={id('tcpNodelay')} className="font-normal">
            {t('coreEditor.openvpn.field.tcpNodelay', { defaultValue: 'Send TCP packets at once (tcp-nodelay)' })}
            <span className="text-muted-foreground block text-xs font-normal">{t('coreEditor.openvpn.field.tcpNodelayHint', { defaultValue: 'Lowers latency on tcp. No effect on udp.' })}</span>
          </Label>
          <Switch id={id('tcpNodelay')} checked={instance.tcpNodelay} disabled={disabled} onCheckedChange={checked => onChange({ tcpNodelay: checked })} />
        </div>
        <div className="grid min-w-0 content-start gap-1.5">
          <Label htmlFor={id('renegSec')}>{t('coreEditor.openvpn.field.renegSec', { defaultValue: 'Renegotiate keys after (s)' })}</Label>
          <Input id={id('renegSec')} className="h-10" dir="ltr" type="number" inputMode="numeric" min={0} max={OPENVPN_MAX_RENEG_SEC} disabled={disabled} value={instance.renegSec} isError={invalid('renegSec')} onChange={e => numberField('renegSec', e.target.value)} />
          <p className={cn('text-xs', invalid('renegSec') ? 'text-destructive' : 'text-muted-foreground')}>
            {invalid('renegSec')
              ? t('coreEditor.openvpn.issue.renegSec', { defaultValue: '0 for the default, or a whole number up to 86400.' })
              : t('coreEditor.openvpn.field.renegSecHint', { defaultValue: '0 is the OpenVPN default (3600). Raise it for phones that drop on renegotiation.' })}
          </p>
        </div>
        <div className="grid min-w-0 content-start gap-1.5">
          <Label htmlFor={id('verb')}>{t('coreEditor.openvpn.field.verb', { defaultValue: 'Log level (verb)' })}</Label>
          <Input id={id('verb')} className="h-10" dir="ltr" type="number" inputMode="numeric" min={0} max={OPENVPN_MAX_VERB} disabled={disabled} value={instance.verb} isError={invalid('verb')} onChange={e => numberField('verb', e.target.value)} />
          <p className={cn('text-xs', invalid('verb') ? 'text-destructive' : 'text-muted-foreground')}>
            {invalid('verb')
              ? t('coreEditor.openvpn.issue.verb', { defaultValue: '0 for the default, or a whole number up to 11.' })
              : t('coreEditor.openvpn.field.verbHint', { defaultValue: 'The server log. 0 is 3; raise it only while hunting a problem.' })}
          </p>
        </div>
        <div className="grid min-w-0 content-start gap-1.5">
          <Label htmlFor={id('sndbuf')}>{t('coreEditor.openvpn.field.sndbuf', { defaultValue: 'Send buffer (bytes)' })}</Label>
          <Input id={id('sndbuf')} className="h-10" dir="ltr" type="number" inputMode="numeric" min={0} max={OPENVPN_MAX_SOCKET_BUFFER} disabled={disabled} value={instance.sndbuf} isError={invalid('sndbuf')} onChange={e => numberField('sndbuf', e.target.value)} />
          <p className={cn('text-xs', invalid('sndbuf') ? 'text-destructive' : 'text-muted-foreground')}>
            {invalid('sndbuf')
              ? t('coreEditor.openvpn.issue.sndbuf', { defaultValue: '0, or a whole number from 65536 to 16777216.' })
              : t('coreEditor.openvpn.field.socketBufferHint', { defaultValue: '0 leaves it to the system.' })}
          </p>
        </div>
        <div className="grid min-w-0 content-start gap-1.5">
          <Label htmlFor={id('rcvbuf')}>{t('coreEditor.openvpn.field.rcvbuf', { defaultValue: 'Receive buffer (bytes)' })}</Label>
          <Input id={id('rcvbuf')} className="h-10" dir="ltr" type="number" inputMode="numeric" min={0} max={OPENVPN_MAX_SOCKET_BUFFER} disabled={disabled} value={instance.rcvbuf} isError={invalid('rcvbuf')} onChange={e => numberField('rcvbuf', e.target.value)} />
          <p className={cn('text-xs', invalid('rcvbuf') ? 'text-destructive' : 'text-muted-foreground')}>
            {invalid('rcvbuf')
              ? t('coreEditor.openvpn.issue.rcvbuf', { defaultValue: '0, or a whole number from 65536 to 16777216.' })
              : t('coreEditor.openvpn.field.socketBufferHint', { defaultValue: '0 leaves it to the system.' })}
          </p>
        </div>
        <div className="grid min-w-0 content-start gap-1.5">
          <Label htmlFor={id('tlsVersionMin')}>{t('coreEditor.openvpn.field.tlsVersionMin', { defaultValue: 'Lowest TLS version' })}</Label>
          <Select value={instance.tlsVersionMin} disabled={disabled} onValueChange={value => onChange({ tlsVersionMin: value as OpenVpnInstanceDraft['tlsVersionMin'] })}>
            <SelectTrigger id={id('tlsVersionMin')} className="h-10 w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="default">{t('coreEditor.openvpn.field.tlsVersionMinDefault', { defaultValue: 'OpenVPN default' })}</SelectItem>
              {OPENVPN_ALLOWED_TLS_VERSIONS_MIN.map(version => (
                <SelectItem key={version} value={version}>
                  {version}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="grid min-w-0 content-start gap-1.5 sm:col-span-2">
          <Label htmlFor={id('tlsGroups')}>{t('coreEditor.openvpn.field.tlsGroups', { defaultValue: 'TLS groups' })}</Label>
          <Input id={id('tlsGroups')} className="h-10" dir="ltr" placeholder="X25519, secp384r1" disabled={disabled} value={instance.tlsGroups.join(', ')} isError={invalid('tlsGroups')} onChange={e => onChange({ tlsGroups: e.target.value.split(',').map(entry => entry.trim()).filter(entry => entry !== '') as OpenVpnInstanceDraft['tlsGroups'] })} />
          <p className={cn('text-xs', invalid('tlsGroups') ? 'text-destructive' : 'text-muted-foreground')}>
            {invalid('tlsGroups')
              ? t('coreEditor.openvpn.issue.tlsGroups', { defaultValue: 'Comma-separated names from the list the server knows.' })
              : t('coreEditor.openvpn.field.tlsGroupsHint', { defaultValue: "Comma-separated, in order of preference. Empty uses the system's own list." })}
          </p>
        </div>
      </div>
    </div>
  )
}
