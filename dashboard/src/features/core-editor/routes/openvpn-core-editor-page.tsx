import PageHeader from '@/components/layout/page-header'
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from '@/components/ui/alert-dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { CoreEditorLayout } from '@/features/core-editor/components/shell/core-editor-layout'
import { SectionTabStrip, type SectionTabItem } from '@/features/core-editor/components/shell/core-section-sidebar'
import { OpenVpnInstanceCard } from '@/features/core-editor/components/openvpn/openvpn-instance-card'
import { OpenVpnPkiPanel } from '@/features/core-editor/components/openvpn/openvpn-pki-panel'
import { carriedCoreName } from '@/features/core-editor/kit/core-kind'
import {
  createDefaultOpenVpnInstance,
  createNewOpenVpnDraft,
  getOpenVpnPersistConfig,
  OPENVPN_MAX_INSTANCES,
  openVpnConfigToDraft,
  readServerPki,
  type OpenVpnCoreDraft,
  type OpenVpnInstanceDraft,
  type OpenVpnInstanceField,
} from '@/features/core-editor/kit/openvpn-config'
import { useAdmin } from '@/hooks/use-admin'
import useDirDetection from '@/hooks/use-dir-detection'
import { cn } from '@/lib/utils'
import { getGetCoreConfigQueryKey, getGetOpenvpnServerConfigQueryKey, useCreateCoreConfig, useGetCoreConfig, useGetOpenvpnServerConfig, useModifyCoreConfig } from '@/service/api'
import { hasPermission } from '@/utils/rbac'
import { queryClient } from '@/utils/query-client'
import { AlertTriangle, ArrowLeft, KeyRound, Plus, Server } from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useLocation, useNavigate, useSearchParams } from 'react-router'
import { toast } from 'sonner'

type OpenVpnTab = 'servers' | 'pki'

const TABS: readonly SectionTabItem<OpenVpnTab>[] = [
  { id: 'servers', labelKey: 'coreEditor.openvpn.tab.servers', defaultLabel: 'Servers', icon: Server },
  { id: 'pki', labelKey: 'coreEditor.openvpn.tab.pki', defaultLabel: 'PKI', icon: KeyRound },
]

type EditorSnapshot = { name: string; draft: OpenVpnCoreDraft }

/** Full-page editor for an OpenVPN core. `coreId` `null` creates a core. The PKI is created by the panel and never shown. */
export function OpenVpnCoreEditorPage({ coreId }: { coreId: number | null }) {
  const dir = useDirDetection()
  const { t } = useTranslation()
  const { admin } = useAdmin()
  const navigate = useNavigate()
  const location = useLocation()
  const [, setSearchParams] = useSearchParams()
  const isNew = coreId === null
  const canUpdateCores = hasPermission(admin, 'cores', 'update')

  const { data: coreData, isLoading, isError } = useGetCoreConfig(coreId ?? 0, { query: { enabled: !isNew } })
  const { data: serverConfig } = useGetOpenvpnServerConfig(coreId ?? 0, { query: { enabled: !isNew && hasPermission(admin, 'cores', 'read') } })
  const createMutation = useCreateCoreConfig()
  const modifyMutation = useModifyCoreConfig()

  const serverSnapshot = useMemo<EditorSnapshot | null>(() => {
    if (isNew || !coreData) return null
    const parsed = openVpnConfigToDraft(coreData.config)
    return parsed.ok ? { name: coreData.name, draft: parsed.draft } : null
  }, [isNew, coreData])

  const [baseline, setBaseline] = useState<EditorSnapshot | null>(() => (isNew ? { name: carriedCoreName(location.state), draft: createNewOpenVpnDraft() } : serverSnapshot))
  const [name, setName] = useState(() => baseline?.name ?? '')
  const [draft, setDraft] = useState<OpenVpnCoreDraft | null>(() => baseline?.draft ?? null)
  const [restartNodes, setRestartNodes] = useState(true)
  const [saving, setSaving] = useState(false)
  const [discardOpen, setDiscardOpen] = useState(false)
  const [pendingKind, setPendingKind] = useState<string | null>(null)
  const [activeTab, setActiveTab] = useState<OpenVpnTab>('servers')
  const [nameSubmitAttempted, setNameSubmitAttempted] = useState(false)
  const hydratedFromRef = useRef<EditorSnapshot | null>(serverSnapshot)

  const dirty = baseline !== null && draft !== null && (name !== baseline.name || JSON.stringify(draft) !== JSON.stringify(baseline.draft))

  const loadSnapshot = useCallback((snapshot: EditorSnapshot) => {
    setBaseline(snapshot)
    setName(snapshot.name)
    setDraft(snapshot.draft)
  }, [])

  // A refetch replaces the editor only while it has no unsaved edits, as the other core editors do.
  useEffect(() => {
    if (!serverSnapshot) return
    const hydratedFrom = hydratedFromRef.current
    if (hydratedFrom && JSON.stringify(hydratedFrom) === JSON.stringify(serverSnapshot)) return
    if (hydratedFrom && dirty) return
    hydratedFromRef.current = serverSnapshot
    loadSnapshot(serverSnapshot)
  }, [serverSnapshot, dirty, loadSnapshot])

  const persist = useMemo(() => (draft ? getOpenVpnPersistConfig(draft, { isNew }) : { ok: false as const, issues: ['instances'] }), [draft, isNew])
  const invalidFields = useMemo(() => {
    const map = new Map<number, Set<OpenVpnInstanceField>>()
    if (persist.ok) return map
    for (const path of persist.issues) {
      const [, index, field] = path.split('.')
      if (index === undefined || field === undefined) continue
      map.set(Number(index), new Set([...(map.get(Number(index)) ?? []), field as OpenVpnInstanceField]))
    }
    return map
  }, [persist])

  const changeInstance = useCallback((index: number, patch: Partial<OpenVpnInstanceDraft>) => {
    setDraft(current => (current ? { ...current, instances: current.instances.map((instance, i) => (i === index ? { ...instance, ...patch } : instance)) } : current))
  }, [])

  const addInstance = useCallback(() => {
    setDraft(current => (current && current.instances.length < OPENVPN_MAX_INSTANCES ? { ...current, instances: [...current.instances, createDefaultOpenVpnInstance()] } : current))
  }, [])

  const removeInstance = useCallback((index: number) => {
    setDraft(current => (current && current.instances.length > 1 ? { ...current, instances: current.instances.filter((_, i) => i !== index) } : current))
  }, [])

  const invalidateCoreQueries = useCallback((id: number) => {
    queryClient.invalidateQueries({ queryKey: ['/api/cores'] })
    queryClient.invalidateQueries({ queryKey: ['/api/cores/simple'] })
    queryClient.invalidateQueries({ queryKey: getGetCoreConfigQueryKey(id) })
    queryClient.invalidateQueries({ queryKey: getGetOpenvpnServerConfigQueryKey(id) })
  }, [])

  const handleBack = useCallback(() => {
    if (dirty) {
      setDiscardOpen(true)
      return
    }
    navigate('/nodes/cores')
  }, [dirty, navigate])

  const discardDraft = useCallback(() => {
    if (!baseline) return
    setName(baseline.name)
    setDraft(baseline.draft)
    setNameSubmitAttempted(false)
  }, [baseline])

  const confirmDiscardAndLeave = useCallback(() => {
    discardDraft()
    setDiscardOpen(false)
    navigate('/nodes/cores')
  }, [discardDraft, navigate])

  const changeCoreKind = (value: string) => {
    setSearchParams(
      prev => {
        const p = new URLSearchParams(prev)
        if (value === 'wg' || value === 'mtproto') p.set('kind', value)
        else p.delete('kind')
        return p
      },
      { replace: true, state: { coreName: name } },
    )
  }

  const switchNewCoreKind = (value: string) => {
    if (!isNew || value === 'openvpn') return
    if (dirty) {
      setPendingKind(value)
      return
    }
    changeCoreKind(value)
  }

  const handleSave = useCallback(async () => {
    const trimmedName = name.trim()
    if (!trimmedName) {
      setNameSubmitAttempted(true)
      toast.error(t('coreConfigModal.nameRequired', { defaultValue: 'Core name is required' }))
      return
    }
    setNameSubmitAttempted(false)
    if (!draft || !persist.ok) {
      if (!persist.ok) {
        toast.error(t('coreEditor.openvpn.fixIssues', { defaultValue: 'Fix the highlighted fields before saving.' }))
        setActiveTab('servers')
      }
      return
    }
    setSaving(true)
    try {
      const data = { name: trimmedName, type: 'openvpn' as const, config: persist.config, exclude_inbound_tags: [], fallbacks_inbound_tags: [] }
      if (isNew) {
        const res = await createMutation.mutateAsync({ data })
        toast.success(t('coreConfigModal.createSuccess', { name: trimmedName }))
        queryClient.invalidateQueries({ queryKey: ['/api/cores'] })
        queryClient.invalidateQueries({ queryKey: ['/api/cores/simple'] })
        navigate(`/nodes/cores/${res.id}`, { replace: true })
      } else {
        await modifyMutation.mutateAsync({ coreId: coreId, data, params: { restart_nodes: restartNodes } })
        toast.success(t('coreConfigModal.editSuccess', { name: trimmedName }))
        setBaseline({ name, draft })
        invalidateCoreQueries(coreId)
      }
    } catch (e: unknown) {
      const err = e as { data?: { detail?: unknown }; response?: { _data?: { detail?: unknown }; data?: { detail?: unknown } }; message?: string }
      const detail = err?.data?.detail ?? err?.response?._data?.detail ?? err?.response?.data?.detail
      toast.error(typeof detail === 'string' ? detail : detail ? JSON.stringify(detail) : (err?.message ?? String(e)))
    } finally {
      setSaving(false)
    }
  }, [name, draft, persist, isNew, coreId, restartNodes, createMutation, modifyMutation, navigate, invalidateCoreQueries, t])

  if (!isNew && !coreData && (isError || !isLoading)) {
    return (
      <div className="space-y-4 py-8">
        <p className="text-destructive text-sm">{t('coreEditor.loadFailed', { defaultValue: 'Could not load this core.' })}</p>
        <Button type="button" variant="outline" onClick={() => navigate('/nodes/cores')}>
          {t('coreEditor.backToList', { defaultValue: 'Back to cores' })}
        </Button>
      </div>
    )
  }

  if (!isNew && (isLoading || baseline === null)) {
    return (
      <div className="flex min-h-0 flex-1 flex-col gap-4 p-4" aria-busy="true">
        <Skeleton className="h-10 w-full max-w-2xl" />
        <Skeleton className="h-64 w-full rounded-md" />
      </div>
    )
  }

  if (draft === null) return null

  const nameRequiredMessage = t('coreConfigModal.nameRequired', { defaultValue: 'Core name is required' })
  const showNameRequired = nameSubmitAttempted && name.trim() === ''
  const serversHaveIssues = !persist.ok && persist.issues.some(path => path.startsWith('instances'))
  const savingNow = saving || createMutation.isPending || modifyMutation.isPending

  const header = (
    <div className="flex min-w-0 flex-col gap-2 sm:flex-row sm:items-center sm:justify-between sm:gap-3">
      <div className="flex min-w-0 flex-1 items-center gap-2 sm:gap-3">
        <Button type="button" variant="ghost" size="icon" disabled={savingNow} className={cn('mt-0.5 h-11 w-11 shrink-0 sm:mt-0', dir === 'rtl' && 'rotate-180')} onClick={handleBack} aria-label={t('back', { defaultValue: 'Back' })}>
          <ArrowLeft className="h-5 w-5" />
        </Button>
        <div className="min-w-0 flex-1 space-y-2">
          <div className="grid max-w-2xl grid-cols-[1fr_auto] items-center gap-2 sm:gap-3">
            <Input
              value={name}
              disabled={savingNow}
              onChange={e => {
                const nextName = e.target.value
                setName(nextName)
                if (nextName.trim()) setNameSubmitAttempted(false)
              }}
              isError={showNameRequired}
              className="h-10 font-medium"
              placeholder={showNameRequired ? nameRequiredMessage : t('coreConfigModal.namePlaceholder', { defaultValue: 'Core name' })}
              aria-invalid={showNameRequired}
            />
            <Select value="openvpn" onValueChange={switchNewCoreKind} disabled={!isNew || savingNow}>
              <SelectTrigger className="h-10 w-28 shrink-0 px-2 sm:w-[180px] sm:px-3" aria-label={t('coreConfigModal.backendType', { defaultValue: 'Backend type' })}>
                <SelectValue placeholder={t('coreConfigModal.backendType', { defaultValue: 'Type' })} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="xray">Xray</SelectItem>
                <SelectItem value="wg">WireGuard</SelectItem>
                <SelectItem value="mtproto">MTProto</SelectItem>
                <SelectItem value="openvpn">OpenVPN</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>
      </div>
    </div>
  )

  const serversTab =
    draft.instances.length === 0 ? (
      <p className="text-destructive text-sm">{t('coreEditor.openvpn.issue.instances', { defaultValue: 'Add at least one server.' })}</p>
    ) : (
      <div className="space-y-4">
        {draft.instances.map((instance, index) => (
          <OpenVpnInstanceCard
            key={index}
            index={index}
            instance={instance}
            invalidFields={invalidFields.get(index) ?? new Set()}
            canRemove={draft.instances.length > 1}
            disabled={savingNow}
            onChange={patch => changeInstance(index, patch)}
            onRemove={() => removeInstance(index)}
          />
        ))}
        <Button type="button" variant="outline" size="sm" className="justify-self-start" disabled={savingNow || draft.instances.length >= OPENVPN_MAX_INSTANCES} onClick={addInstance}>
          <Plus className="h-4 w-4" />
          {t('coreEditor.openvpn.instance.add', { defaultValue: 'Add server' })}
        </Button>
        {draft.instances.length >= OPENVPN_MAX_INSTANCES && <p className="text-muted-foreground text-xs">{t('coreEditor.openvpn.instance.maxReached', { defaultValue: 'A core allows at most 16 servers.' })}</p>}
      </div>
    )

  const pkiTab = (
    <OpenVpnPkiPanel
      coreId={coreId}
      fallback={draft.pki}
      server={serverConfig !== undefined ? readServerPki(serverConfig) : undefined}
      loading={!isNew && !serverConfig && !isError}
      canRotate={canUpdateCores}
      onRotated={() => coreId !== null && invalidateCoreQueries(coreId)}
    />
  )

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <CoreEditorLayout
        header={header}
        sectionHeader={
          <>
            <PageHeader
              title={activeTab === 'servers' ? t('coreEditor.openvpn.tab.servers', { defaultValue: 'Servers' }) : t('coreEditor.openvpn.tab.pki', { defaultValue: 'PKI' })}
              description={
                activeTab === 'servers'
                  ? t('coreEditor.openvpn.sectionDesc.servers', {
                      defaultValue: 'One OpenVPN server per port and client network. Hosts and groups refer to a server by its name.',
                    })
                  : t('coreEditor.openvpn.sectionDesc.pki', {
                      defaultValue: 'The certificates every client verifies the server with. The panel creates them; the server key never leaves the panel.',
                    })
              }
              className="flex-wrap gap-x-3 gap-y-2 py-2.5 sm:gap-4 sm:py-4 md:pt-6"
            />
            <SectionTabStrip items={TABS.map(tab => ({ ...tab, hasIssue: tab.id === 'servers' && serversHaveIssues }))} active={activeTab} onSelect={setActiveTab} />
          </>
        }
        showSectionTabs={false}
        main={
          <div className="space-y-6">
            {serversHaveIssues && activeTab === 'servers' && (
              <div className="border-amber-500/30 bg-amber-500/5 flex items-start gap-2 rounded-md border p-3 text-sm">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden />
                <p>{t('coreEditor.openvpn.fixIssues', { defaultValue: 'Fix the highlighted fields before saving.' })}</p>
              </div>
            )}
            {activeTab === 'servers' ? serversTab : pkiTab}
          </div>
        }
        dirty={dirty}
        canSave={isNew || dirty}
        saveLabel={isNew ? t('create', { defaultValue: 'Create' }) : undefined}
        onSave={handleSave}
        onDiscard={discardDraft}
        onCancel={handleBack}
        saving={savingNow}
        showRestart={!isNew}
        restartNodes={restartNodes}
        onRestartChange={setRestartNodes}
      />
      <AlertDialog open={discardOpen} onOpenChange={setDiscardOpen}>
        <AlertDialogContent dir={dir}>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('coreEditor.discardTitle', { defaultValue: 'Discard changes?' })}</AlertDialogTitle>
            <AlertDialogDescription>{t('coreEditor.discardDesc', { defaultValue: 'You have unsaved edits. Leave without saving?' })}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('cancel')}</AlertDialogCancel>
            <AlertDialogAction onClick={confirmDiscardAndLeave}>{t('coreEditor.leave', { defaultValue: 'Leave' })}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <AlertDialog
        open={pendingKind !== null}
        onOpenChange={open => {
          if (!open) setPendingKind(null)
        }}
      >
        <AlertDialogContent dir={dir}>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('coreEditor.openvpn.switchKindTitle', { defaultValue: 'Change core type?' })}</AlertDialogTitle>
            <AlertDialogDescription>{t('coreEditor.openvpn.switchKindDescription', { defaultValue: 'Your OpenVPN configuration will be discarded. The core name will be kept.' })}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('cancel')}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                if (pendingKind) changeCoreKind(pendingKind)
                setPendingKind(null)
              }}
            >
              {t('coreEditor.openvpn.switchKindConfirm', { defaultValue: 'Discard and change type' })}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
