import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Textarea } from '@/components/ui/textarea'
import { previewConnection } from '@/features/nodes/forms/node-form'
import { useConnectNode } from '@/service/api'
import { queryClient } from '@/utils/query-client'

interface ConnectNodeBoxProps {
  name: string
  coreConfigId: number
  onConnected: () => void
}

// The message the panel answers with for a rejected request (a malformed string, an endpoint that is already registered).
const rejectionDetail = (error: unknown): string | undefined => {
  const detail = (error as { response?: { _data?: { detail?: unknown } } })?.response?._data?.detail
  return typeof detail === 'string' ? detail : undefined
}

export function ConnectNodeBox({ name, coreConfigId, onConnected }: ConnectNodeBoxProps) {
  const { t } = useTranslation()
  const [value, setValue] = useState('')
  const connectMutation = useConnectNode()
  const preview = value.trim() ? previewConnection(value) : undefined
  const invalid = value.trim().length > 0 && !preview
  const needsNameAndCore = !name.trim() || !coreConfigId

  const handleConnect = async () => {
    if (!preview || needsNameAndCore) return
    try {
      const created = await connectMutation.mutateAsync({
        data: { connection_string: value.trim(), name: name.trim(), core_config_id: coreConfigId },
      })
      toast.success(t('nodes.createSuccess', { name: created.name }))
      queryClient.invalidateQueries({ queryKey: ['/api/nodes'] })
      queryClient.invalidateQueries({ queryKey: ['/api/nodes/simple'] })
      setValue('')
      onConnected()
    } catch (error) {
      toast.error(rejectionDetail(error) ?? t('nodeModal.connectInvalid'))
    }
  }

  return (
    <div className="space-y-2 rounded-md border p-3">
      <div className="space-y-0.5">
        <p className="text-sm font-medium">{t('nodeModal.connectTitle')}</p>
        <p className="text-muted-foreground text-xs">{t('nodeModal.connectHelp')}</p>
      </div>
      <Textarea value={value} onChange={e => setValue(e.target.value)} placeholder={t('nodeModal.connectPlaceholder')} rows={2} className="font-mono text-xs" disabled={connectMutation.isPending} />
      {invalid && (
        <p role="alert" className="text-destructive text-xs">
          {t('nodeModal.connectInvalid')}
        </p>
      )}
      {preview && (
        <>
          <p className="text-muted-foreground text-xs">{t('nodeModal.connectWillAdd', { address: preview.address, port: preview.port, protocol: preview.protocol })}</p>
          {needsNameAndCore && <p className="text-muted-foreground text-xs">{t('nodeModal.connectNeedNameCore')}</p>}
          <Button type="button" size="sm" onClick={handleConnect} disabled={connectMutation.isPending || needsNameAndCore}>
            {connectMutation.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : t('nodeModal.connectButton')}
          </Button>
        </>
      )}
    </div>
  )
}
