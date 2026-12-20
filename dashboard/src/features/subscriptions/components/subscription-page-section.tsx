import { FormControl, FormDescription, FormField, FormItem, FormLabel, FormMessage } from '@/components/ui/form'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { Palette } from 'lucide-react'
import { useTranslation } from 'react-i18next'

import type { SubscriptionSettingsForm } from './subscription-settings-schema'

export interface SubscriptionPageSectionProps {
  form: SubscriptionSettingsForm
}

/** The brand and the words a custom subscription page shows as its own. Every field may stay empty. */
export function SubscriptionPageSection({ form }: SubscriptionPageSectionProps) {
  const { t } = useTranslation()

  return (
    <div className="space-y-3">
      <div className="space-y-2">
        <h3 className="text-base font-semibold sm:text-lg">{t('settings.subscriptions.page.title', { defaultValue: 'Subscription page' })}</h3>
        <p className="text-muted-foreground text-xs sm:text-sm">
          {t('settings.subscriptions.page.description', {
            defaultValue: 'What your subscription page shows as its own. Leave a field empty to keep the default.',
          })}
        </p>
      </div>

      <FormField
        control={form.control}
        name="page_brand.name"
        render={({ field }) => (
          <FormItem className="space-y-2">
            <div className="flex items-center gap-1.5">
              <FormLabel className="flex items-center gap-2 text-xs font-medium sm:text-sm">
                <Palette className="h-4 w-4" />
                {t('settings.subscriptions.page.brandName', { defaultValue: 'Shop name' })}
              </FormLabel>
            </div>
            <FormControl>
              <Input dir="auto" maxLength={64} placeholder={t('settings.subscriptions.page.brandNamePlaceholder', { defaultValue: 'Your shop' })} {...field} value={field.value ?? ''} />
            </FormControl>
            <FormDescription className="text-muted-foreground text-xs sm:text-sm">
              {t('settings.subscriptions.page.brandNameDescription', { defaultValue: 'Shown at the top of the subscription page.' })}
            </FormDescription>
            <FormMessage />
          </FormItem>
        )}
      />

      <FormField
        control={form.control}
        name="page_brand.logo_url"
        render={({ field }) => (
          <FormItem className="space-y-2">
            <FormLabel className="text-xs font-medium sm:text-sm">{t('settings.subscriptions.page.logoUrl', { defaultValue: 'Logo URL' })}</FormLabel>
            <FormControl>
              <Input dir="ltr" type="url" maxLength={1024} placeholder="https://example.com/logo.png" {...field} value={field.value ?? ''} />
            </FormControl>
            <FormDescription className="text-muted-foreground text-xs sm:text-sm">
              {t('settings.subscriptions.page.logoUrlDescription', { defaultValue: 'An image the page loads over https.' })}
            </FormDescription>
            <FormMessage />
          </FormItem>
        )}
      />

      <FormField
        control={form.control}
        name="page_brand.brand_color"
        render={({ field }) => (
          <FormItem className="space-y-2">
            <FormLabel className="text-xs font-medium sm:text-sm">{t('settings.subscriptions.page.brandColor', { defaultValue: 'Brand colour' })}</FormLabel>
            <FormControl>
              <Input dir="ltr" maxLength={9} placeholder="#7c3aed" {...field} value={field.value ?? ''} />
            </FormControl>
            <FormDescription className="text-muted-foreground text-xs sm:text-sm">
              {t('settings.subscriptions.page.brandColorDescription', { defaultValue: 'A CSS colour such as #7c3aed, used for buttons and highlights.' })}
            </FormDescription>
            <FormMessage />
          </FormItem>
        )}
      />

      <FormField
        control={form.control}
        name="page_texts.tagline"
        render={({ field }) => (
          <FormItem className="space-y-2">
            <FormLabel className="text-xs font-medium sm:text-sm">{t('settings.subscriptions.page.tagline', { defaultValue: 'Tagline' })}</FormLabel>
            <FormControl>
              <Textarea dir="auto" maxLength={256} rows={2} className="resize-none" {...field} value={field.value ?? ''} />
            </FormControl>
            <FormDescription className="text-muted-foreground text-xs sm:text-sm">
              {t('settings.subscriptions.page.taglineDescription', { defaultValue: 'One line under the name.' })}
            </FormDescription>
            <FormMessage />
          </FormItem>
        )}
      />

      <FormField
        control={form.control}
        name="page_texts.expired"
        render={({ field }) => (
          <FormItem className="space-y-2">
            <FormLabel className="text-xs font-medium sm:text-sm">{t('settings.subscriptions.page.expired', { defaultValue: 'Expired message' })}</FormLabel>
            <FormControl>
              <Textarea dir="auto" maxLength={512} rows={3} className="resize-none" {...field} value={field.value ?? ''} />
            </FormControl>
            <FormDescription className="text-muted-foreground text-xs sm:text-sm">
              {t('settings.subscriptions.page.expiredDescription', { defaultValue: 'Shown instead of the configs when the subscription has ended.' })}
            </FormDescription>
            <FormMessage />
          </FormItem>
        )}
      />

      <FormField
        control={form.control}
        name="page_openvpn_content"
        render={({ field }) => (
          <FormItem className="flex flex-row items-center justify-between gap-3 rounded-md border p-3">
            <div className="space-y-0.5">
              <FormLabel className="text-xs font-medium sm:text-sm">
                {t('settings.subscriptions.page.openvpnContent', { defaultValue: 'OpenVPN files as text' })}
              </FormLabel>
              <FormDescription className="text-muted-foreground text-xs">
                {t('settings.subscriptions.page.openvpnContentDescription', {
                  defaultValue: 'The page data carries each OpenVPN file as text, for a "copy the file" button. The text holds the password.',
                })}
              </FormDescription>
            </div>
            <FormControl>
              <Switch checked={field.value === true} onCheckedChange={field.onChange} />
            </FormControl>
          </FormItem>
        )}
      />

      <FormField
        control={form.control}
        name="page_wireguard_content"
        render={({ field }) => (
          <FormItem className="flex flex-row items-center justify-between gap-3 rounded-md border p-3">
            <div className="space-y-0.5">
              <FormLabel className="text-xs font-medium sm:text-sm">
                {t('settings.subscriptions.page.wireguardContent', { defaultValue: 'WireGuard files as text' })}
              </FormLabel>
              <FormDescription className="text-muted-foreground text-xs">
                {t('settings.subscriptions.page.wireguardContentDescription', {
                  defaultValue: 'The page data carries each WireGuard file as text. The text holds the private key.',
                })}
              </FormDescription>
            </div>
            <FormControl>
              <Switch checked={field.value === true} onCheckedChange={field.onChange} />
            </FormControl>
          </FormItem>
        )}
      />

      <FormField
        control={form.control}
        name="page_texts.footer"
        render={({ field }) => (
          <FormItem className="space-y-2">
            <FormLabel className="text-xs font-medium sm:text-sm">{t('settings.subscriptions.page.footer', { defaultValue: 'Footer' })}</FormLabel>
            <FormControl>
              <Textarea dir="auto" maxLength={512} rows={2} className="resize-none" {...field} value={field.value ?? ''} />
            </FormControl>
            <FormDescription className="text-muted-foreground text-xs sm:text-sm">
              {t('settings.subscriptions.page.footerDescription', { defaultValue: 'The last line of the page, support text for instance.' })}
            </FormDescription>
            <FormMessage />
          </FormItem>
        )}
      />
    </div>
  )
}
