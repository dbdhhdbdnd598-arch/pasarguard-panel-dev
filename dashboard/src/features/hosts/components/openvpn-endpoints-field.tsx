import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import useDirDetection from '@/hooks/use-dir-detection'
import { cn } from '@/lib/utils'
import { Plus, Trash2 } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { UseFormReturn } from 'react-hook-form'
import { OPENVPN_MAX_ENDPOINTS, type HostFormValues, type OpenVpnEndpointFormValue } from '@/features/hosts/forms/host-form'

const EMPTY_ROW: OpenVpnEndpointFormValue = { address: '', port: 1194, protocol: 'udp' }

interface OpenVpnEndpointsFieldProps {
  form: UseFormReturn<HostFormValues>
}

/** The endpoints of an OpenVPN host: a repeatable list of {address, port, protocol} rows.
 *
 * Optional by design. Left empty, the host is reached through every address of its Address field on its Port
 * over the inbound's transport; once a row is here, the rows are used instead. */
export function OpenVpnEndpointsField({ form }: OpenVpnEndpointsFieldProps) {
  const { t } = useTranslation()
  const dir = useDirDetection()
  const rows = form.watch('openvpn_endpoints') ?? []
  const errors = form.formState.errors.openvpn_endpoints
  const atCap = rows.length >= OPENVPN_MAX_ENDPOINTS

  const setRows = (next: OpenVpnEndpointFormValue[]) =>
    form.setValue('openvpn_endpoints', next.length > 0 ? next : undefined, { shouldDirty: true, shouldTouch: true, shouldValidate: true })

  const update = (index: number, patch: Partial<OpenVpnEndpointFormValue>) =>
    setRows(rows.map((row, i) => (i === index ? { ...row, ...patch } : row)))

  return (
    <div className="space-y-3 border-t pt-4">
      <div className="space-y-1">
        <p className="text-sm font-medium">{t('hostsDialog.openvpn.endpoints.title', { defaultValue: 'Endpoints' })}</p>
        <p className="text-muted-foreground text-xs">
          {t('hostsDialog.openvpn.endpoints.hint', {
            defaultValue: "Optional. Each row is one more address, port and transport the client can try, all inside one profile. The Address and Port above always stay in the profile too: rows are added beside them, never instead of them, so this is how you give the host a second port or transport.",
          })}
        </p>
      </div>

      {rows.length > 0 && (
        <ul className="space-y-2" aria-label={t('hostsDialog.openvpn.endpoints.list', { defaultValue: 'OpenVPN endpoints' })}>
          {rows.map((row, index) => {
            const rowError = errors && Array.isArray(errors) ? errors[index] : undefined
            return (
              <li key={index} className="grid grid-cols-[minmax(0,1fr)_6rem_6rem_auto] items-start gap-2">
                <div className="min-w-0 space-y-1">
                  <Input
                    dir="ltr"
                    placeholder="203.0.113.10"
                    autoComplete="off"
                    aria-label={t('hostsDialog.openvpn.endpoints.address', { defaultValue: 'Address' })}
                    value={row.address}
                    isError={!!rowError?.address}
                    onChange={e => update(index, { address: e.target.value })}
                  />
                  {rowError?.address && <p className="text-destructive text-xs">{rowError.address.message}</p>}
                </div>
                <div className="min-w-0 space-y-1">
                  <Input
                    dir="ltr"
                    type="number"
                    min={1}
                    max={65535}
                    autoComplete="off"
                    aria-label={t('hostsDialog.port', { defaultValue: 'Port' })}
                    value={Number.isNaN(row.port) ? '' : row.port}
                    isError={!!rowError?.port}
                    onChange={e => update(index, { port: e.target.value === '' ? Number.NaN : Number.parseInt(e.target.value, 10) })}
                  />
                  {rowError?.port && <p className="text-destructive text-xs">{rowError.port.message}</p>}
                </div>
                <Select dir={dir} value={row.protocol} onValueChange={(value: 'udp' | 'tcp') => update(index, { protocol: value })}>
                  <SelectTrigger
                    className={cn('w-full', rowError?.protocol && 'border-destructive')}
                    aria-label={t('hostsDialog.openvpn.endpoints.protocol', { defaultValue: 'Transport' })}
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="udp">UDP</SelectItem>
                    <SelectItem value="tcp">TCP</SelectItem>
                  </SelectContent>
                </Select>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  className="text-muted-foreground hover:text-destructive"
                  aria-label={t('hostsDialog.openvpn.endpoints.remove', { defaultValue: 'Remove endpoint' })}
                  onClick={() => setRows(rows.filter((_, i) => i !== index))}
                >
                  <Trash2 className="h-4 w-4" />
                </Button>
              </li>
            )
          })}
        </ul>
      )}

      <div className="space-y-1">
        <Button type="button" variant="outline" size="sm" disabled={atCap} onClick={() => setRows([...rows, EMPTY_ROW])}>
          <Plus className="me-2 h-4 w-4" />
          {t('hostsDialog.openvpn.endpoints.add', { defaultValue: 'Add endpoint' })}
        </Button>
        {atCap && (
          <p className="text-muted-foreground text-xs">
            {t('hostsDialog.openvpn.endpoints.cap', {
              defaultValue: 'A host can have at most {{count}} endpoints.',
              count: OPENVPN_MAX_ENDPOINTS,
            })}
          </p>
        )}
      </div>
    </div>
  )
}
