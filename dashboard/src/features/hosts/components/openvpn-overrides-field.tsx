import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from '@/components/ui/accordion'
import { FormControl, FormField, FormItem, FormLabel, FormMessage } from '@/components/ui/form'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import type { HostFormValues } from '@/features/hosts/forms/host-form'
import { useTranslation } from 'react-i18next'
import type { UseFormReturn } from 'react-hook-form'

type NumberField = 'tun_mtu' | 'mssfix' | 'reneg_sec' | 'connect_retry' | 'connect_timeout' | 'ping_restart'
type FlagField = 'remote_random' | 'float' | 'persist_tun' | 'persist_key' | 'route_nopull'

interface OpenVpnOverridesFieldProps {
  form: UseFormReturn<HostFormValues>
}

const numberField = (form: UseFormReturn<HostFormValues>, name: NumberField, label: string, placeholder: string) => (
  <FormField
    key={name}
    control={form.control}
    name={`openvpn_overrides.${name}`}
    render={({ field }) => (
      <FormItem>
        <FormLabel>{label}</FormLabel>
        <FormControl>
          <Input
            type="number"
            inputMode="numeric"
            placeholder={placeholder}
            {...field}
            value={field.value ?? ''}
            onChange={(e) => field.onChange(e.target.value === '' ? undefined : Number(e.target.value))}
          />
        </FormControl>
        <FormMessage />
      </FormItem>
    )}
  />
)

const flagField = (form: UseFormReturn<HostFormValues>, name: FlagField, label: string) => (
  <FormField
    key={name}
    control={form.control}
    name={`openvpn_overrides.${name}`}
    render={({ field }) => (
      <FormItem className="flex items-center justify-between gap-4">
        <FormLabel className="font-normal">{label}</FormLabel>
        <FormControl>
          <Switch checked={field.value === true} onCheckedChange={field.onChange} />
        </FormControl>
      </FormItem>
    )}
  />
)

/** The client-side settings an OpenVPN host may override. Every t() key is written out as a literal, which is
 * what the locale scan of this repository reads. */
export const OpenVpnOverridesField = ({ form }: OpenVpnOverridesFieldProps) => {
  const { t } = useTranslation()

  return (
    <Accordion type="single" collapsible>
      <AccordionItem value="openvpn-overrides" className="border-none">
        <AccordionTrigger className="py-2 text-sm font-medium">
          {t('hostsDialog.openvpn.overrides.title', { defaultValue: 'Client overrides' })}
        </AccordionTrigger>
        <AccordionContent className="space-y-4 pt-2">
          <p className="text-muted-foreground text-xs">
            {t('hostsDialog.openvpn.overrides.hint', {
              defaultValue:
                'Optional. Leave a field empty to keep OpenVPN defaults. Server settings such as cipher and auth come from the core.',
            })}
          </p>
          <FormField
            control={form.control}
            name="openvpn_overrides.protocol"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('hostsDialog.openvpn.overrides.protocol', { defaultValue: 'Transport' })}</FormLabel>
                <Select
                  value={field.value ?? '__inbound'}
                  onValueChange={(value) => field.onChange(value === '__inbound' ? null : value)}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="__inbound">
                      {t('hostsDialog.openvpn.overrides.protocolInbound', { defaultValue: "The inbound's" })}
                    </SelectItem>
                    <SelectItem value="udp">UDP</SelectItem>
                    <SelectItem value="tcp">TCP</SelectItem>
                  </SelectContent>
                </Select>
                <FormMessage />
              </FormItem>
            )}
          />
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            {numberField(form, 'tun_mtu', t('hostsDialog.openvpn.overrides.tunMtu', { defaultValue: 'Tunnel MTU' }), '1500')}
            {numberField(form, 'mssfix', t('hostsDialog.openvpn.overrides.mssfix', { defaultValue: 'MSS fix' }), '1360')}
            {numberField(
              form,
              'reneg_sec',
              t('hostsDialog.openvpn.overrides.renegSec', { defaultValue: 'Key renegotiation (s)' }),
              '3600',
            )}
            {numberField(
              form,
              'connect_retry',
              t('hostsDialog.openvpn.overrides.connectRetry', { defaultValue: 'Connect retry (s)' }),
              '1',
            )}
            {numberField(
              form,
              'connect_timeout',
              t('hostsDialog.openvpn.overrides.connectTimeout', { defaultValue: 'Connect timeout (s)' }),
              '120',
            )}
            {numberField(
              form,
              'ping_restart',
              t('hostsDialog.openvpn.overrides.pingRestart', { defaultValue: 'Ping restart (s)' }),
              '60',
            )}
          </div>
          <div className="space-y-3">
            {flagField(
              form,
              'remote_random',
              t('hostsDialog.openvpn.overrides.remoteRandom', { defaultValue: 'Randomize address order' }),
            )}
            {flagField(form, 'float', t('hostsDialog.openvpn.overrides.float', { defaultValue: 'Allow client IP changes (float)' }))}
            {flagField(
              form,
              'persist_tun',
              t('hostsDialog.openvpn.overrides.persistTun', { defaultValue: 'Keep tun device across restarts' }),
            )}
            {flagField(
              form,
              'persist_key',
              t('hostsDialog.openvpn.overrides.persistKey', { defaultValue: 'Keep keys across restarts' }),
            )}
            {flagField(
              form,
              'route_nopull',
              t('hostsDialog.openvpn.overrides.routeNopull', { defaultValue: 'Ignore server-pushed routes' }),
            )}
          </div>
        </AccordionContent>
      </AccordionItem>
    </Accordion>
  )
}
