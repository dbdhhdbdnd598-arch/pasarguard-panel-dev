import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from '@/components/ui/alert-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import type { OpenVpnPkiStatus } from '@/features/core-editor/kit/openvpn-config'
import { useRotateOpenvpnPki } from '@/service/api'
import { ShieldCheck, ShieldOff } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

type OpenVpnPkiPanelProps = {
  coreId: number | null
  /** What the editor knows from the saved core; the server config refines it once loaded. */
  fallback: OpenVpnPkiStatus
  server: { generated: boolean; caReference: string | null } | undefined
  loading: boolean
  canRotate: boolean
  onRotated: () => void
}

/** The PKI of an OpenVPN core as the admin sees it: whether one exists, a reference to tell two apart, and rotation. */
export function OpenVpnPkiPanel({ coreId, fallback, server, loading, canRotate, onRotated }: OpenVpnPkiPanelProps) {
  const { t } = useTranslation()
  const [confirmOpen, setConfirmOpen] = useState(false)
  const rotate = useRotateOpenvpnPki()
  const isNew = coreId === null
  const status = server ?? fallback

  const rotatePki = async () => {
    setConfirmOpen(false)
    if (!coreId) return
    try {
      await rotate.mutateAsync({ coreId })
      toast.success(t('coreEditor.openvpn.pki.rotated', { defaultValue: 'A new PKI was generated.' }))
      onRotated()
    } catch (error) {
      toast.error(detailOf(error) ?? t('coreEditor.openvpn.pki.rotateFailed', { defaultValue: 'Could not generate a new PKI.' }))
    }
  }

  return (
    <div className="space-y-4 rounded-md border p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 items-center gap-2">
          {loading ? (
            <Skeleton className="h-5 w-32" />
          ) : (
            <>
              {status.generated ? <ShieldCheck className="text-primary h-5 w-5 shrink-0" aria-hidden /> : <ShieldOff className="text-muted-foreground h-5 w-5 shrink-0" aria-hidden />}
              <h3 className="text-sm font-medium">
                {isNew
                  ? t('coreEditor.openvpn.pki.titleNew', { defaultValue: 'PKI is generated when the core is created' })
                  : status.generated
                    ? t('coreEditor.openvpn.pki.titleReady', { defaultValue: 'PKI is ready' })
                    : t('coreEditor.openvpn.pki.titleMissing', { defaultValue: 'No PKI' })}
              </h3>
              {!isNew && status.generated && (
                <Badge dir="ltr" variant="secondary" className="font-mono text-[10px]">
                  {t('coreEditor.openvpn.pki.caReference', { defaultValue: 'CA {{reference}}', reference: status.caReference ?? '' })}
                </Badge>
              )}
            </>
          )}
        </div>
        {!isNew && canRotate && (
          <Button type="button" variant="outline" size="sm" disabled={loading || rotate.isPending} onClick={() => setConfirmOpen(true)}>
            {status.generated ? t('coreEditor.openvpn.pki.rotate', { defaultValue: 'Rotate PKI' }) : t('coreEditor.openvpn.pki.generate', { defaultValue: 'Generate PKI' })}
          </Button>
        )}
      </div>

      <div className="text-muted-foreground space-y-1 text-xs leading-relaxed">
        <p>{t('coreEditor.openvpn.pki.desc', { defaultValue: 'The panel creates the certificate authority, the server certificate and the tls-crypt key. Clients verify the server with the certificate authority; the server key never leaves the panel.' })}</p>
        {!isNew && status.generated && <p>{t('coreEditor.openvpn.pki.rotateHint', { defaultValue: 'Rotating gives every client a new certificate authority to trust, so every .ovpn already downloaded stops working until the user fetches their subscription again.' })}</p>}
      </div>

      <div className="grid gap-1.5">
        <Label className="text-muted-foreground text-xs font-normal">{t('coreEditor.openvpn.pki.contents', { defaultValue: 'What clients receive' })}</Label>
        <ul className="text-xs">
          <li>{t('coreEditor.openvpn.pki.caCert', { defaultValue: 'Certificate authority (CA) certificate' })}</li>
          <li>{t('coreEditor.openvpn.pki.serverCert', { defaultValue: 'Server certificate' })}</li>
          <li>{t('coreEditor.openvpn.pki.tlsCryptKey', { defaultValue: 'tls-crypt key' })}</li>
        </ul>
      </div>

      <AlertDialog open={confirmOpen} onOpenChange={setConfirmOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('coreEditor.openvpn.pki.confirmTitle', { defaultValue: 'Generate a new PKI?' })}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('coreEditor.openvpn.pki.confirmDescription', {
                defaultValue: 'Every .ovpn already downloaded stops working until each user fetches their subscription again. Running connections are not dropped by the panel; they fail on their next reconnect.',
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('cancel', { defaultValue: 'Cancel' })}</AlertDialogCancel>
            <AlertDialogAction variant="destructive" disabled={rotate.isPending} onClick={rotatePki}>
              {t('coreEditor.openvpn.pki.confirmAction', { defaultValue: 'Generate new PKI' })}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

function detailOf(error: unknown): string | undefined {
  const err = error as { data?: { detail?: unknown }; response?: { _data?: { detail?: unknown }; data?: { detail?: unknown } }; message?: string }
  const detail = err?.data?.detail ?? err?.response?._data?.detail ?? err?.response?.data?.detail
  if (typeof detail === 'string') return detail
  if (detail) return JSON.stringify(detail)
  return err?.message
}
